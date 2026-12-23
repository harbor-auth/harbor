package oidc

import (
	"context"
	"strings"
	"time"

	"github.com/harbor-auth/harbor/internal/crypto"
)

// IntrospectRequest is the domain model for an RFC 7662 token introspection
// request. It is populated from the HTTP layer (oidcapi) after parsing the
// form-encoded body and authenticating the caller.
//
// Fields:
//   - Token: the access or refresh token to introspect (required).
//   - TokenTypeHint: optional hint ("access_token" or "refresh_token") to
//     optimize lookup order.
//   - ClientID: the authenticated caller's client_id (from Basic auth).
//   - IsAdmin: true when the caller authenticated with an admin Bearer token;
//     admin callers may introspect any token (cross-client allowed).
type IntrospectRequest struct {
	// Token is the access or refresh token to introspect. May be a JWT
	// (access token) or an opaque string (refresh token).
	Token string

	// TokenTypeHint is an optional hint about the token type. If omitted, the
	// introspection handler tries both access and refresh token lookups.
	// Valid values: "access_token", "refresh_token".
	TokenTypeHint string

	// ClientID is the authenticated caller's client_id. For Basic auth, this
	// is the username; for admin Bearer tokens, this may be empty (admin
	// callers are identified by IsAdmin=true instead).
	ClientID string

	// IsAdmin is true when the caller authenticated with an admin Bearer token.
	// Admin callers may introspect any token regardless of audience; non-admin
	// callers may only introspect tokens whose `aud` matches their ClientID
	// (cross-client isolation, RFC 7662 §2.1).
	IsAdmin bool
}

type AccountTokenVerifier interface {
	IsAccountTokenCurrent(ctx context.Context, tokenID, userID, region, clientID string) (bool, error)
}

type BusinessReadinessStore interface {
	BusinessRecoveryReady(ctx context.Context, tokenID, clientID, region string) (bool, error)
}

// IntrospectResponse is the domain model for an RFC 7662 token introspection
// response. The Active field is always present; additional claims are only
// populated when Active is true.
//
// For inactive tokens (expired, revoked, malformed, or cross-client queries),
// only Active=false is set — no other claims are leaked (enumeration
// resistance, docs/DESIGN.md §3.3, §3.5).
type IntrospectResponse struct {
	// Active is true if the token is valid, not expired, and not revoked.
	// False otherwise (expired, revoked, malformed, or cross-client query).
	Active        bool
	BusinessReady *bool

	// Sub is the pairwise subject identifier (PPID) for the token's user.
	// Only present when Active is true.
	Sub string

	// Scope is the space-delimited list of granted scopes.
	// Only present when Active is true.
	Scope string

	// ClientID is the client_id that the token was issued to.
	// Only present when Active is true.
	ClientID string

	// Exp is the token expiration time as Unix timestamp (seconds since epoch).
	// Only present when Active is true.
	Exp int64

	// Iat is the token issuance time as Unix timestamp (seconds since epoch).
	// Only present when Active is true.
	Iat int64

	// Iss is the issuer URL that minted the token.
	// Only present when Active is true.
	Iss string

	// Aud is the intended audience (typically the client_id).
	// Only present when Active is true.
	Aud string

	// Jti is the unique token identifier (JWT ID).
	// Only present when Active is true and the token is a JWT.
	Jti string

	// TokenType is the type of the token (e.g., "Bearer").
	// Only present when Active is true.
	TokenType string
}

// InactiveIntrospectResponse returns an IntrospectResponse with Active=false
// and no other claims. Use this for all negative introspection outcomes
// (expired, revoked, malformed, cross-client) to ensure enumeration resistance.
func InactiveIntrospectResponse() IntrospectResponse {
	return IntrospectResponse{Active: false}
}

// IntrospectConfig holds the dependencies for token introspection.
type IntrospectConfig struct {
	Clients           ClientRegistry
	Grants            GrantStore
	AccountTokens     AccountTokenVerifier
	BusinessClientID  string
	BusinessReadiness BusinessReadinessStore

	// Verifier is the shared JWT verifier used by all token consumers. When
	// supplied, the remaining verification fields are ignored.
	Verifier *JWTVerifier

	// Signers are the signing keys used to verify access token signatures.
	// The first is the active signer; additional entries support rotation
	// overlap (§7.3).
	Signers []crypto.Signer

	// Filter is the in-process bloom filter for revoked JTIs. If nil,
	// revocation checking is skipped.
	Filter RevocationFilter

	// RevokedChecker performs DB introspection on bloom filter hits.
	// If nil, filter hits are treated as confirmed revocations (fail-closed).
	RevokedChecker RevokedJTIChecker

	// ExpectedIssuer pins accepted tokens to this regional issuer.
	ExpectedIssuer string

	// Now overrides the clock for deterministic tests. Defaults to time.Now.
	Now func() time.Time
}

// Introspector handles RFC 7662 token introspection.
type Introspector struct {
	clients           ClientRegistry
	grants            GrantStore
	accountTokens     AccountTokenVerifier
	businessClientID  string
	businessReadiness BusinessReadinessStore

	verifier *JWTVerifier
}

// NewIntrospector creates an Introspector with the given configuration.
func NewIntrospector(cfg IntrospectConfig) *Introspector {
	if cfg.Verifier != nil {
		return &Introspector{clients: cfg.Clients, grants: cfg.Grants, accountTokens: cfg.AccountTokens, businessClientID: cfg.BusinessClientID, businessReadiness: cfg.BusinessReadiness, verifier: cfg.Verifier}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	verifier, err := NewJWTVerifier(JWTVerifierConfig{Signers: cfg.Signers, Filter: cfg.Filter,
		RevokedChecker: cfg.RevokedChecker, ExpectedIssuer: cfg.ExpectedIssuer, Now: now})
	if err != nil {
		// Introspection has an enumeration-resistant inactive response. Retain an
		// empty verifier so a bad configured key fails closed instead of panicking.
		verifier, _ = NewJWTVerifier(JWTVerifierConfig{Now: now}) //nolint:errcheck // empty configuration is valid by construction
	}
	return &Introspector{clients: cfg.Clients, grants: cfg.Grants, accountTokens: cfg.AccountTokens, businessClientID: cfg.BusinessClientID, businessReadiness: cfg.BusinessReadiness, verifier: verifier}
}

// Introspect validates an access token and returns its active status and
// metadata. All failure modes (malformed, expired, revoked, cross-client)
// return {active:false} with no other claims for enumeration resistance.
//
// The introspection pipeline is:
//  1. Parse and decode the JWT
//  2. Verify ES256 signature against known signers
//  3. Check exp claim against current time
//  4. Check bloom filter for JTI (MightContain)
//  5. On filter hit: DB introspection to confirm (IsRevoked)
//  6. Enforce aud == req.ClientID unless req.IsAdmin
//
//harbor:invariant INV-INTROSPECT-ENUMERATION-RESISTANCE
func (i *Introspector) Introspect(ctx context.Context, req IntrospectRequest) IntrospectResponse {
	var requirements []AccessTokenRequirements
	if !req.IsAdmin {
		requirements = append(requirements, AccessTokenRequirements{ExpectedAudience: req.ClientID})
	}
	claims, err := i.verifier.VerifyAccessToken(ctx, req.Token, requirements...)
	if err != nil {
		return InactiveIntrospectResponse()
	}

	if i.grants == nil || i.clients == nil || claims.GrantID == "" {
		return InactiveIntrospectResponse()
	}
	client, registered := i.clients.Lookup(ctx, claims.Audience)
	if !registered || len(scopesMissing(client.ScopesAllowed, strings.Fields(claims.Scope))) > 0 {
		return InactiveIntrospectResponse()
	}
	grant, found, err := i.grants.FindGrantByPPID(ctx, claims.Subject, claims.Audience)
	if err != nil || !found || grant.ID != claims.GrantID || len(scopesMissing(ConsentedScopes(grant), strings.Fields(claims.Scope))) > 0 {
		return InactiveIntrospectResponse()
	}
	if i.accountTokens != nil {
		current, err := i.accountTokens.IsAccountTokenCurrent(ctx, claims.JTI, grant.UserID, grant.Region, claims.Audience)
		if err != nil || !current {
			return InactiveIntrospectResponse()
		}
	}

	// Step 6: Cross-client isolation — aud must match caller's client_id
	// unless the caller is an admin (IsAdmin=true).
	// All checks passed — token is active
	resp := IntrospectResponse{
		Active:    true,
		Sub:       claims.Subject,
		Scope:     claims.Scope,
		ClientID:  claims.Audience,
		Exp:       claims.Expiry.Unix(),
		Iat:       claims.IssuedAt.Unix(),
		Iss:       claims.Issuer,
		Aud:       claims.Audience,
		Jti:       claims.JTI,
		TokenType: "Bearer",
	}
	if i.businessClientID != "" && claims.Audience == i.businessClientID {
		if i.businessReadiness == nil {
			return InactiveIntrospectResponse()
		}
		ready, err := i.businessReadiness.BusinessRecoveryReady(ctx, claims.JTI, claims.Audience, grant.Region)
		if err != nil {
			return InactiveIntrospectResponse()
		}
		resp.BusinessReady = &ready
	}
	return resp
}

// BusinessEligibilityToken validates a business client's access token while
// exposing only the token ID, region and current-session result to Core's
// authenticated eligibility endpoint. This lets deny-only cleanup distinguish
// a safely stale account binding from an unknown, expired, revoked or
// cross-client token without changing RFC 7662's inactive response.
func (i *Introspector) BusinessEligibilityToken(ctx context.Context, token, clientID string) (tokenID, region string, valid, current bool, err error) {
	if i.businessClientID == "" || clientID != i.businessClientID || i.verifier == nil {
		return "", "", false, false, nil
	}
	claims, verifyErr := i.verifier.VerifyAccessToken(ctx, token, AccessTokenRequirements{ExpectedAudience: clientID})
	verified := verifyErr == nil && claims != nil
	if !verified || claims.GrantID == "" || i.grants == nil || i.clients == nil {
		return "", "", false, false, nil
	}
	client, registered := i.clients.Lookup(ctx, claims.Audience)
	if !registered || len(scopesMissing(client.ScopesAllowed, strings.Fields(claims.Scope))) > 0 {
		return "", "", false, false, nil
	}
	grant, found, lookupErr := i.grants.FindGrantByPPID(ctx, claims.Subject, claims.Audience)
	if lookupErr != nil {
		return "", "", false, false, lookupErr
	}
	if !found || grant.ID != claims.GrantID || grant.UserID == "" || grant.Region == "" || len(scopesMissing(ConsentedScopes(grant), strings.Fields(claims.Scope))) > 0 {
		return "", "", false, false, nil
	}
	current = true
	if i.accountTokens != nil {
		current, err = i.accountTokens.IsAccountTokenCurrent(ctx, claims.JTI, grant.UserID, grant.Region, claims.Audience)
		if err != nil {
			return "", "", false, false, err
		}
	}
	return claims.JTI, grant.Region, true, current, nil
}
