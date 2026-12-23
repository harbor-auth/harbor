package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"
)

// Recovery ceremony bounds are deliberately independent of signup and login
// session clocks. Persisted deadlines may shorten these windows, never extend
// them.
const (
	RecoveryRequestLifetime      = 30 * time.Minute
	RecoveryEmailCodeLifetime    = 10 * time.Minute
	RecoveryRegistrationLifetime = 5 * time.Minute
	RecoveryAlertHold            = 15 * time.Minute
)

var ErrInvalidRecoveryPolicy = errors.New("identity: invalid recovery policy")
var ErrRecoveryProofCombination = errors.New("identity: invalid recovery proof combination")

type RecoveryPolicy string

const (
	RecoveryPolicyEmail            RecoveryPolicy = "email"
	RecoveryPolicyProtected        RecoveryPolicy = "protected"
	RecoveryPolicyBusinessTwoEmail RecoveryPolicy = "business_two_email"
)

type RecoveryProofKind string

const (
	RecoveryProofEmail     RecoveryProofKind = "email"
	RecoveryProofTOTP      RecoveryProofKind = "totp"
	RecoveryProofSavedCode RecoveryProofKind = "recovery_code"
)

// ValidateRecoveryProofCombination applies the proof-count and timing rules
// after individual proofs have been verified. The caller must set distinct
// email contacts only when the two submitted email codes match different
// preverified contacts attached to this request.
func ValidateRecoveryProofCombination(policy RecoveryPolicy, kinds []RecoveryProofKind, holdElapsed, distinctEmailContacts bool) error {
	if len(kinds) == 1 && policy == RecoveryPolicyEmail && kinds[0] == RecoveryProofEmail && holdElapsed {
		return nil
	}
	if len(kinds) != 2 {
		return ErrRecoveryProofCombination
	}
	for _, kind := range kinds {
		if kind != RecoveryProofEmail && kind != RecoveryProofTOTP && kind != RecoveryProofSavedCode {
			return ErrRecoveryProofCombination
		}
	}
	if kinds[0] == kinds[1] && (policy != RecoveryPolicyBusinessTwoEmail || kinds[0] != RecoveryProofEmail) {
		return ErrRecoveryProofCombination
	}
	if policy == RecoveryPolicyProtected {
		return nil
	}
	if policy == RecoveryPolicyBusinessTwoEmail {
		if kinds[0] == RecoveryProofEmail && kinds[1] == RecoveryProofEmail {
			if holdElapsed && distinctEmailContacts {
				return nil
			}
			return ErrRecoveryProofCombination
		}
		return nil
	}
	return ErrRecoveryProofCombination
}

// ValidateRecoveryPolicy fails closed for unknown persisted values and keeps
// the business-only two-inbox option from being applied to personal accounts.
func ValidateRecoveryPolicy(policy RecoveryPolicy, businessProtected bool) error {
	switch policy {
	case RecoveryPolicyEmail:
		if businessProtected {
			return ErrInvalidRecoveryPolicy
		}
	case RecoveryPolicyProtected:
	case RecoveryPolicyBusinessTwoEmail:
		if !businessProtected {
			return ErrInvalidRecoveryPolicy
		}
	default:
		return ErrInvalidRecoveryPolicy
	}
	return nil
}

// CanRemoveRecoveryAuthenticator keeps a protected personal account's final
// usable backup in place. A verified email and an unused saved account recovery
// code form an alternate pair after the authenticator is removed. Business
// two-email recovery remains available independently.
func CanRemoveRecoveryAuthenticator(policy RecoveryPolicy, enabled, hasActiveFactor, hasVerifiedPrimary, hasUnusedSavedCode bool) bool {
	if !enabled || !hasActiveFactor || policy != RecoveryPolicyProtected {
		return true
	}
	return hasVerifiedPrimary && hasUnusedSavedCode
}

// CanRemoveRecoveryAuthenticatorWithBusinessProtection reports whether MFA
// removal leaves the account's required recovery backup usable. Business
// protection accepts a verified two-email path, a saved account recovery code,
// or a spare passkey. Personal protected recovery requires a verified email
// and a saved account recovery code after its authenticator is removed.
func CanRemoveRecoveryAuthenticatorWithBusinessProtection(policy RecoveryPolicy, businessProtected, enabled, hasActiveFactor, hasVerifiedPrimary, hasTwoEmail, hasUnusedSavedCode, hasSparePasskey bool) bool {
	if !enabled || !hasActiveFactor {
		return true
	}
	if businessProtected {
		return hasTwoEmail || (hasVerifiedPrimary && (hasUnusedSavedCode || hasSparePasskey))
	}
	if policy == RecoveryPolicyEmail {
		return true
	}
	return policy == RecoveryPolicyProtected && hasVerifiedPrimary && hasUnusedSavedCode
}

// RecoveryCodeVerifier returns a keyed verifier suitable for the
// recovery_request_contacts.code_verifier column. Callers must supply a
// dedicated secret key (never a logging or encryption key) and bind the code
// to request, contact and policy version so codes cannot cross ceremonies.
func RecoveryCodeVerifier(key []byte, requestID, contactID string, policyVersion int64, code string) ([]byte, error) {
	if len(key) < 32 || requestID == "" || contactID == "" || policyVersion < 1 || code == "" {
		return nil, errors.New("identity: invalid recovery code verifier input")
	}
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("harbor-recovery-email-code-v1\x00"))
	_, _ = h.Write([]byte(requestID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(contactID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(policyVersion, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(code))
	return h.Sum(nil), nil
}

// RecoveryCodeMatches compares a submitted code verifier without leaking the
// matching prefix through timing.
func RecoveryCodeMatches(expected, actual []byte) bool {
	return len(expected) == sha256.Size && hmac.Equal(expected, actual)
}
