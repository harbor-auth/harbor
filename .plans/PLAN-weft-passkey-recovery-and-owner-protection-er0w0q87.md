# Independent security review and owner recovery controls

## Scope

Resolve the blocking settings gap: authenticated users need a durable, verified second recovery address and a usable explicit business two-email opt-in backed by current server-side eligibility. Then re-review recovery proof, replacement, cancellation, regional/mail paths, and document evidence and residual findings.

## Steps

1. Trace current BFF identity/session middleware, WebAuthn step-up ceremonies, region/client eligibility binding, recovery contact persistence, and worker mail pipeline.
2. Add regression tests for the inert business controls and for unauthenticated/ineligible/non-fresh-passkey changes.
3. Implement an authenticated second-address challenge and mail delivery, verify it, and persist the distinct contact; implement passkey-guarded business opt-in gated by validated eligibility and verified contacts.
4. Wire visible controls and Maybe later behavior into security settings, plus browser/HTTP/database integration coverage.
5. Re-run recovery and owner-protection suites, inspect proof/replacement and owner race paths, update the review with current evidence and findings.
6. Commit incrementally and push the task branch; complete task only with no unresolved blocking/high findings.
