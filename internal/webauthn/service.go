package webauthn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// ErrClonedAuthenticator is returned from FinishLogin when the authenticator's
// signature counter regressed — a signal the passkey may have been cloned
// (docs/DESIGN.md §3.1). Harbor fails the assertion closed rather than scoring
// the risk, consistent with the security-first posture.
var ErrClonedAuthenticator = errors.New("webauthn: possible cloned authenticator (sign count regression)")

// Config is the Relying Party configuration for the ceremonies.
type Config struct {
	// RPID is the Relying Party ID — the effective domain, no scheme/port
	// (e.g. "harbor.id"). Passkeys are scoped to it.
	RPID string
	// RPDisplayName is a human-facing name shown by the authenticator UI.
	RPDisplayName string
	// RPOrigins are the fully-qualified origins permitted to run ceremonies
	// (e.g. "https://eu.harbor.id").
	RPOrigins []string
}

// Service runs the passkey registration and assertion ceremonies. It owns the
// certified go-webauthn engine and coordinates the Store (credentials) and
// SessionStore (challenges); it holds no per-request state.
type Service struct {
	wa       *gowebauthn.WebAuthn
	store    Store
	sessions SessionStore
}

// NewService validates the RP config and returns a ready Service.
func NewService(cfg Config, store Store, sessions SessionStore) (*Service, error) {
	if store == nil {
		return nil, errors.New("webauthn: credential store is required")
	}
	if sessions == nil {
		return nil, errors.New("webauthn: ceremony session store is required")
	}
	wa, err := gowebauthn.New(&gowebauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
	})
	if err != nil {
		return nil, err
	}
	return &Service{wa: wa, store: store, sessions: sessions}, nil
}

// BeginRegistration starts enrolling a new passkey for an existing user. It
// returns the creation options to relay to the browser and an opaque session
// key the caller must echo back to FinishRegistration (via an HttpOnly cookie).
//
// ResidentKeyRequirementRequired is set so that newly enrolled passkeys are
// client-side discoverable (stored on the authenticator), enabling the
// discoverable-login flow (docs/DESIGN.md §3.1).
func (s *Service) BeginRegistration(ctx context.Context, userID []byte) (*protocol.CredentialCreation, string, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	options, session, err := s.wa.BeginRegistration(user,
		gowebauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		gowebauthn.WithCredentialParameters(append(
			[]protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA44},
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA65},
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA87},
			},
			gowebauthn.CredentialParametersDefault()...,
		)),
	)
	if err != nil {
		return nil, "", err
	}
	return s.persistSession(ctx, options, session)
}

// BeginRecoveryRegistration shares the ordinary passkey creation ceremony but
// keeps recovery persistence under the caller's request transaction.
func (s *Service) BeginRecoveryRegistration(ctx context.Context, userID []byte) (*protocol.CredentialCreation, string, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if len(user.WebAuthnCredentials()) == 0 {
		return nil, "", ErrRecoveryRequiresExistingCredential
	}
	options, session, err := s.wa.BeginRegistration(user,
		gowebauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		gowebauthn.WithCredentialParameters(append([]protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA44}, {Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA65}, {Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA87}}, gowebauthn.CredentialParametersDefault()...)),
	)
	if err != nil {
		return nil, "", err
	}
	return s.persistSession(ctx, options, session)
}

// FinishRegistration verifies the authenticator's attestation response against
// the stored challenge and, on success, persists the new passkey.
func (s *Service) FinishRegistration(ctx context.Context, userID []byte, sessionKey string, body io.Reader) (*gowebauthn.Credential, error) {
	cred, err := s.verifyRegistration(ctx, userID, sessionKey, body)
	if err != nil {
		return nil, err
	}
	// First-passkey registration completes enrollment: persist the credential
	// and flip the user from "pending" to "active" atomically (design decision 3,
	// §11.1). A DB-backed store does both in one transaction and rolls back on
	// any failure, so we never leave a half-enrolled account.
	if err := s.store.AddCredentialAndActivateUser(ctx, userID, *cred); err != nil {
		return nil, err
	}
	return cred, nil
}

// FinishRecoveryRegistration verifies the attestation for a passkey enrolled
// during an account-recovery session and, on success, persists the fresh
// credential and THEN clears the user's recovery_required flag (REQ-005,
// docs/DESIGN.md §11.1).
//
// Ordering is the whole point: the credential is stored first, and
// recovery_required is cleared only after that write succeeds. If either write
// fails the flag stays set, so the account remains fenced to enrollment-only
// and can never be "recovered" without a working fresh passkey. Unlike
// first-time enrollment this uses AddCredential (not
// AddCredentialAndActivateUser): a recovering user is already active.
func (s *Service) FinishRecoveryRegistration(ctx context.Context, userID []byte, sessionKey string, body io.Reader) (*gowebauthn.Credential, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(user.WebAuthnCredentials()) == 0 {
		return nil, ErrRecoveryRequiresExistingCredential
	}
	cred, err := s.verifyRegistration(ctx, userID, sessionKey, body)
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceCredentialsForRecovery(ctx, userID, *cred); err != nil {
		return nil, err
	}
	return cred, nil
}

// VerifyRecoveryRegistration verifies and consumes a recovery ceremony without
// writing the credential. The caller must commit it with the bound request.
func (s *Service) VerifyRecoveryRegistration(ctx context.Context, userID []byte, sessionKey string, body io.Reader) (*gowebauthn.Credential, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(user.WebAuthnCredentials()) == 0 {
		return nil, ErrRecoveryRequiresExistingCredential
	}
	return s.verifyRegistration(ctx, userID, sessionKey, body)
}

// verifyRegistration takes the stored ceremony session and validates the
// authenticator's attestation, returning the new credential. It is shared by
// the first-time and recovery registration paths so their verification cannot
// diverge; only the persistence step after it differs.
func (s *Service) verifyRegistration(ctx context.Context, userID []byte, sessionKey string, body io.Reader) (*gowebauthn.Credential, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	session, err := s.sessions.Take(ctx, sessionKey)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(body)
	if err != nil {
		return nil, err
	}
	return s.wa.CreateCredential(user, session, parsed)
}

// BeginLogin starts an assertion for a known user. It returns the assertion
// options and an opaque session key (echoed to FinishLogin via cookie).
func (s *Service) BeginLogin(ctx context.Context, userID []byte) (*protocol.CredentialAssertion, string, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	options, session, err := s.wa.BeginLogin(user)
	if err != nil {
		return nil, "", err
	}
	key, err := newSessionKey()
	if err != nil {
		return nil, "", err
	}
	if err := s.sessions.Save(ctx, key, *session); err != nil {
		return nil, "", err
	}
	return options, key, nil
}

// BeginDiscoverableLogin starts a discoverable (passkey/usernameless) assertion
// ceremony. No user identity is required upfront — the authenticator returns
// the userHandle in its response, so allowCredentials is empty.
// It returns the assertion options and an opaque session key the caller must
// echo back to FinishDiscoverableLogin (via an HttpOnly cookie).
func (s *Service) BeginDiscoverableLogin(ctx context.Context) (*protocol.CredentialAssertion, string, error) {
	options, session, err := s.wa.BeginDiscoverableLogin()
	if err != nil {
		return nil, "", err
	}
	key, err := newSessionKey()
	if err != nil {
		return nil, "", err
	}
	if err := s.sessions.Save(ctx, key, *session); err != nil {
		return nil, "", err
	}
	return options, key, nil
}

// FinishDiscoverableLogin verifies the authenticator's discoverable assertion
// response. The authenticator supplies the userHandle so no prior user identity
// is needed. On success it persists the advanced signature counter and returns
// the resolved user's canonical UUID as the userID, plus the resolved
// user's recovery_required flag (docs/DESIGN.md §11.1) so callers can scope the
// resulting session correctly instead of defaulting to full access.
//
// Unknown/invalid user handles fail closed with a generic error (§6.5).
// Clone detection (sign-count regression) is preserved: CloneWarning triggers
// ErrClonedAuthenticator and the counter is NOT updated.
func (s *Service) FinishDiscoverableLogin(ctx context.Context, sessionKey string, body io.Reader) (userID string, recoveryRequired bool, cred *gowebauthn.Credential, err error) {
	session, err := s.sessions.Take(ctx, sessionKey)
	if err != nil {
		return "", false, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return "", false, nil, err
	}
	var resolved User
	handler := func(rawID, userHandle []byte) (gowebauthn.User, error) {
		u, err := s.store.GetUser(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		u = u.bindLegacyFlags(rawID, parsed.Response.AuthenticatorData.Flags)
		resolved = u
		return u, nil
	}
	user, credential, err := s.wa.ValidatePasskeyLogin(handler, session, parsed)
	if err != nil {
		return "", false, nil, err
	}
	if credential.Authenticator.CloneWarning {
		return "", false, nil, ErrClonedAuthenticator
	}
	if err := s.store.UpdateCredential(ctx, user.WebAuthnID(), *credential); err != nil {
		return "", false, nil, err
	}
	// Return the CANONICAL user id — the UUID string — not the raw WebAuthn
	// handle.
	//
	// This previously returned base64.RawURLEncoding of the handle. Every
	// consumer downstream treats the returned value as a user id: the BFF
	// writes it into the session (SetUserWithRecoveryStatus), and the OIDC
	// service then hands it to GrantStore.FindGrant, which parses it as a
	// UUID. base64url output contains no dashes, so it can never parse — and
	// the whole authorize flow failed at the consent lookup with
	// "could not check consent status" AFTER a completely successful passkey
	// ceremony. Discoverable credentials are the default login path, so this
	// broke sign-in for every user while looking like a server fault.
	canonical, err := canonicalUserID(user.WebAuthnID())
	if err != nil {
		return "", false, nil, fmt.Errorf("webauthn: resolve canonical user id: %w", err)
	}
	return canonical, resolved.RecoveryRequired(), credential, nil
}

// FinishLogin verifies the authenticator's assertion response. On success it
// persists the advanced signature counter and returns the user's
// recovery_required flag alongside the credential; if the counter regressed it
// fails closed with ErrClonedAuthenticator and does NOT update the stored
// counter.
func (s *Service) FinishLogin(ctx context.Context, userID []byte, sessionKey string, body io.Reader) (cred *gowebauthn.Credential, recoveryRequired bool, err error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	session, err := s.sessions.Take(ctx, sessionKey)
	if err != nil {
		return nil, false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return nil, false, err
	}
	user = user.bindLegacyFlags(parsed.RawID, parsed.Response.AuthenticatorData.Flags)
	assertedCred, err := s.wa.ValidateLogin(user, session, parsed)
	if err != nil {
		return nil, false, err
	}
	if assertedCred.Authenticator.CloneWarning {
		return nil, false, ErrClonedAuthenticator
	}
	if err := s.store.UpdateCredential(ctx, userID, *assertedCred); err != nil {
		return nil, false, err
	}
	return assertedCred, user.RecoveryRequired(), nil
}

// persistSession stores the registration session under a fresh key and returns
// the options + key. Shared by the registration begin path.
func (s *Service) persistSession(ctx context.Context, options *protocol.CredentialCreation, session *gowebauthn.SessionData) (*protocol.CredentialCreation, string, error) {
	key, err := newSessionKey()
	if err != nil {
		return nil, "", err
	}
	if err := s.sessions.Save(ctx, key, *session); err != nil {
		return nil, "", err
	}
	return options, key, nil
}

// newSessionKey returns a 256-bit random, URL-safe opaque session identifier.
func newSessionKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// canonicalUserID converts a WebAuthn user handle into the canonical user id
// string the rest of Harbor uses — a UUID.
//
// The handle is whatever was registered: 16 raw UUID bytes, or the UUID's
// string form as bytes. Both normalise to the same UUID. Returning anything
// else (this once returned base64url of the raw handle) breaks every consumer
// that parses the value as a UUID, most visibly GrantStore.FindGrant during
// the consent check.
func canonicalUserID(handle []byte) (string, error) {
	parsed, err := parseWebAuthnUserID(handle)
	if err != nil {
		return "", err
	}
	return uuid.UUID(parsed.Bytes).String(), nil
}
