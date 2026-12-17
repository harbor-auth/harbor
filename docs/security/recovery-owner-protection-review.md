# Independent security review: recovery and owner protection

Date: 2026-12-17  
Scope: recovery, settings, signup, business-contract, regional persistence and worker changes on `weft/passkey-recovery-and-owner-protection-er0w0q87`.

## Result

**No sign-off. One blocking finding remains:** the browser recovery contract has no production implementation wired into the runtime. The security properties of the proposed transactional protocol therefore cannot be verified end to end, and recovery requests fail closed as unavailable. This is a release blocker, not evidence that the protocol itself is exploitable.

## Findings

### BLOCKER — Browser recovery is not wired to a production protocol

`internal/oidcapi/server.go:271-276` returns `503 service_unavailable` whenever `RecoveryHandler` is nil; all seven recovery API operations delegate to this method (`:279-304`). `cmd/harbor-hot/main.go:325` constructs the production `oidcapi.Config` without setting `RecoveryHandler`. In the management API, `internal/mgmtapi/recovery_protocol.go:62-211` delegates to `RecoveryProtocol`, but repository search finds only the interface and test fake; no concrete implementation calls the generated recovery persistence queries. `WithRecoveryProtocol` is only an injection point (`internal/mgmtapi/server.go:300-303`).

Impact: start, status, cancellation, proof verification, and passkey replacement cannot execute in a deployed graph. The SQL schema and generated queries do not establish atomic proof consumption, one-time replacement, durable budgets, cancellation ordering, or the required two-email policy by themselves. This also prevents meaningful verification of enumeration resistance, email isolation, regional binding, erasure, and failure behavior through the complete request path.

Evidence: `rg -n 'RecoveryHandler|WithRecoveryProtocol|RecoveryProtocol' cmd internal` shows no production wiring or concrete implementation. The management handlers explicitly return 503 when their adapter is nil; OIDC does the same.

Required resolution: implement and wire the regional recovery service and worker before sign-off, then add integration tests exercising the security properties against isolated Postgres/Redis and local mail capture. Keep activation gated until the complete path is configured.

## Reviewed controls (code-level only; not end-to-end validated)

- Browser token: `internal/mgmtapi/recovery_protocol.go:77-89,235-253` creates a 256-bit random cookie, marks it `__Host-`, HttpOnly, Secure and SameSite Strict, stores only its SHA-256 hash, and checks for a cookie on proof/replacement calls.
- Mutation origin checks: `internal/mgmtapi/recovery_protocol.go:220-233` checks pre-session Origin and same-origin fetch metadata. Tests cover missing Origin (`recovery_protocol_test.go:151-162`).
- Request privacy: public status is account-agnostic (`recovery_protocol.go:21-27`); recovery handlers set no-store (`:215-218`) and suppress account details in start response (`recovery_protocol_test.go:53-75`).
- Regional SQL relations and constraints: `db/migrations/0028_regional_recovery_sessions.up.sql` binds requests, contacts, budgets, audit records, eligibility and tokens to region/user relationships. Without a concrete transaction layer, query ordering and fail-closed behavior remain unverified.
- Legacy single-code reset routes return Gone (`internal/mgmtapi/server.go:435-436`); they do not invoke the older ceremony implementation.

## Test evidence

- `go test ./internal/identity ./internal/mfa ./internal/mgmtapi -run 'Recovery'` — passed.
- `go test ./internal/oidcapi -run 'Recovery'` — passed.
- `go test ./internal/bff -run 'Recovery'` — passed.
- Full package run for `identity`, `mfa`, `mgmtapi`, `oidc`, `oidcapi`, and `bff` — `identity`, `mfa`, and `mgmtapi` passed; `oidc`, `oidcapi`, and `bff` were blocked by integration tests requiring `redis-server`, which is not installed in this environment. Recovery-named tests pass independently. The handler-level tests do not clear the production wiring blocker.
