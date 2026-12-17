# Independent security review: recovery and owner protection

Date: 2026-12-17  
Scope: regional recovery runtime, browser proof and replacement flow, recovery settings, signup, business eligibility contract, persistence, sessions, and mail worker on `weft/passkey-recovery-and-owner-protection-er0w0q87`.

## Result

**UNSIGNED — blocking finding remains.** The recovery ceremony is now wired through the production server graph and passes a real database/Redis/mail-capture integration test. Business owner protection is not usable from authenticated settings: the visible two-email control does not enroll or verify a second address, does not persist owner opt-in, and cannot activate `business_two_email`. The code therefore does not meet the owner-protection requirements, and this review cannot sign off.

## Blocking findings

### BLOCKER — Business two-email setup controls are inert

`web/templates/security_recovery.html:39-42` describes business owner protection, but its checkbox only has local HTML state. The “Review the two-email option” link points back to `/dashboard/security#business-title`; neither it nor the “Maybe later” link changes a server-side setting. The template's JavaScript only wires authenticator enrollment and confirmation.

`internal/bff/dashboard.go:134-154` registers `/security/recovery` as an authenticated read-only template route. There is no authenticated settings API for adding/verifying a recovery-only second address or explicitly opting into the business policy. `db/migrations/0028_regional_recovery_sessions.up.sql` stores already-verified `recovery_contacts` and eligibility rows, but defines no pending settings-address challenge. `db/queries/account_recovery.sql` has no contact-verification/activation transaction. Thus no distinct second address can be verified and persisted from this UI, and no explicit owner choice can turn on `business_two_email`.

The existing `POST /business/recovery/eligibility` handler (`internal/oidcapi/business_recovery.go:19-79`) authenticates the configured confidential client, introspects the supplied active token, and records the server-bound eligibility assertion. It is not connected to the signed-in settings route, and eligibility alone intentionally does not activate recovery. There is no settings read/activation flow that consumes current eligibility and ties it to the authenticated user.

**Required resolution:** Add a region-bound, authenticated second-address challenge with durable single-use verification, encrypted address storage, local mail-capture coverage, and atomic contact persistence; require a fresh passkey assertion and current server-validated eligibility for explicit owner opt-in; expose working controls in `/security/recovery`; verify the resulting readiness through Core's contract. “Maybe later” must leave business access usable without silently opting in.

### HIGH — Settings mutations do not require the specified fresh passkey assertion

The only global management step-up path is `bff.StepUpGate` (`internal/bff/stepup.go`) and it uses the TOTP/MFA timestamp stamped by `POST /mfa/verify` (`internal/mgmtapi/mfa.go`). It is not a fresh WebAuthn assertion bound to a specific settings change. The settings route has no mutation handlers today, so no owner activation or address change can enforce the required assertion. Once mutation routes are added, reusing the generic TOTP gate would not satisfy the recovery plan's passkey requirement.

**Required resolution:** Add a one-use WebAuthn assertion ceremony bound to the exact pending settings mutation and authenticated BFF user; reject replay, cross-user/cross-region use, stale sessions, and mismatched or expired mutation intent. Do not treat TOTP step-up as equivalent.

## Reviewed controls and evidence

- **Production graph:** `cmd/harbor-mgmt/main.go:221-255,313-315` constructs `RegionalRecoveryProtocol`, configures TOTP and WebAuthn replacement, wires encrypted recovery mail storage/scheduler/worker, and attaches the protocol when regional recovery is enabled. `cmd/harbor-hot/main.go:290-302,342-344` wires the public OIDC recovery proxy. Startup requires the regional proxy credential and cancellation URL; the disabled path leaves recovery unavailable.
- **End-to-end recovery execution:** `DATABASE_URL=postgres://agent@127.0.0.1:5432/harbor_recovery_runtime_test?sslmode=disable REDIS_URL=redis://127.0.0.1:6379/15 go test -tags integration ./internal/mgmtapi -run '^TestRecoveryEnabledRuntimeStartStatusIntegration$' -count=1 -v` passed. This test creates and removes an isolated schema and exercises the HTTP proxy, browser-bound cookie, captured mail worker, warning and delayed code, invalid and valid proof, status, cancellation, replacement begin, invalid attestation, and a valid signed WebAuthn replacement that retires the old key.
- **Enumeration and isolation:** `internal/mgmtapi/regional_recovery.go:82-190` normalizes identifiers, uses keyed regional hashes to locate primary/backup contacts, returns a generic accepted result for malformed/unknown/ineligible identities, and does not include account details in status. Recovery address payloads are encrypted before queueing. Business start requires two distinct address hashes and alerts all active contacts.
- **Cookie, origin, and CSRF:** `internal/mgmtapi/recovery_protocol.go:77-89,215-233` generates a 256-bit opaque browser cookie, sets `__Host-`, HttpOnly, Secure and SameSite Strict attributes, stores only its hash, applies no-store headers, and checks same-origin mutation metadata. Cancellation link preview is read-only; confirmation is an explicit POST.
- **Regional binding and proof consumption:** `internal/mgmtapi/regional_recovery.go:82-87,290-418` fails closed on region mismatch; locks the account before request/proof state changes; checks policy version, active request, browser binding and expiry; applies durable account-level attempt budgets; and consumes email, recovery-code, and TOTP proofs in the transaction that marks the request verified. Business policy requires two email proofs; the consumer maps them to distinct request contacts.
- **Cancellation and replacement race:** `internal/mgmtapi/regional_recovery.go:251-287,423-470` serializes cancellation on the account and request. `internal/webauthn/store_db.go:321-402` performs credential insertion, old-credential retirement, session-version advance, sibling request invalidation, refresh-session revocation, completion, and audit insertion in one transaction while locking the account/request. Cancellation before commit wins; after commit the request is no longer cancellable.
- **Stale sessions and contract:** `internal/clients/account_session_version.go` records/compares token versions; `internal/oidc/introspect.go` denies stale bindings and fails closed on missing account state. The regional replacement transaction increments the account session version, invalidating prior account tokens.
- **Tests:** `go test ./internal/bff ./internal/mgmtapi ./internal/oidcapi` passed. These suites do not test working owner settings controls. The integration test above exercises the recovery ceremony, not second-address enrollment or owner opt-in.

## Sign-off criteria still unmet

1. A distinct backup email can be entered, receive a captured verification message, and only become an active recovery contact after the one-time challenge is verified.
2. A signed-in owner can see current eligibility, explicitly enable two-email recovery, and see an accurate enabled/readiness state; the control must not be a self-link or local-only checkbox.
3. The settings mutation is bound to the current user, region, current eligibility/token, and a fresh one-use passkey assertion; stale/replayed/cross-user attempts fail closed.
4. A real PostgreSQL/Redis/HTTP/browser test proves the settings flow and the readiness contract end to end, including Maybe later preserving access and leaving policy unchanged.

Until these are implemented and covered, business recovery remains unavailable as an owner-selected usable feature and this review remains unsigned.
