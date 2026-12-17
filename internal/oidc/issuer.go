package oidc

import "context"

// IssueParams are the inputs to minting tokens for a successful code exchange.
type IssueParams struct {
	Issuer         string
	Subject        string // PPID (docs/DESIGN.md §3.2)
	ClientID       string // becomes the token `aud`
	Scope          string
	GrantID        string   // exact canonical grant lifetime (access token only)
	Nonce          string   // bound into the id_token later
	AuthTime       int64    // Unix timestamp when user authenticated (OIDC Core §2)
	ACR            string   // authentication context class reference (OIDC Core §2)
	AMR            []string // authentication methods references (OIDC Core §2)
	SessionVersion int64    // account-wide authentication version; zero for legacy/test issuers
}

// IssuedTokens is the result of a successful token issuance.
type IssuedTokens struct {
	AccessToken string
	IDToken     string
	TokenType   string
	ExpiresIn   int // seconds
	Scope       string

	// RefreshToken is the opaque, rotating, one-time-use refresh token. It is
	RefreshToken     string // populated only when offline_access is granted (DESIGN §3.5).
	RefreshExpiresIn int    // refresh-token lifetime in seconds; 0 when no refresh token.

	// UserID is the internal user UUID for the token's subject. It is NOT a
	// wire field (never serialized to the client) — it is populated by
	// Service.Token/Refresh purely so the oidcapi layer can emit a
	// user-scoped audit event (token.issued/token.refreshed). JWTIssuer.Issue
	// does not set it; it may be "" when unavailable (e.g. stub resolver).
	UserID string
	// AccessTokenID is the signed access token's jti, used only for regional
	// account-version binding before the token is returned to its caller.
	AccessTokenID  string
	SessionVersion int64
}

// TokenIssuer mints the access + ID tokens for a grant. Isolating it behind an
// interface keeps the flow logic testable and lets the real ES256/EdDSA signer
// (keys in the regional HSM; docs/DESIGN.md §7.3) drop in without touching the
// /token exchange logic.
type TokenIssuer interface {
	Issue(ctx context.Context, p IssueParams) (IssuedTokens, error)
}

// accessTokenTTLSeconds is the placeholder access-token lifetime (~10 min;
// docs/DESIGN.md §3.5). Short by design.
const accessTokenTTLSeconds = 600
