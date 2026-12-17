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

## Task 13: Mixed recovery proofs and readiness

1. Add failing regressions for business mixed proof combinations, email-only rejection, delayed two-email timing, and readiness based on confirmed, remaining recovery methods.
2. Allow any distinct pair of enrolled recovery methods for business protection; retain the 15 minute hold only for two-email proof and cancellation through commit.
3. Correct readiness so business owners need two verified recovery contacts or a genuine spare/active backup factor, and account for exhausted saved codes and stale session versions.
4. Verify signup persists the verified primary recovery contact and disclosed personal email policy.
5. Run isolated PostgreSQL/Redis and captured-mail recovery regressions, then `PATH=$HOME/.local/weft-tools/bin:$PATH GOTOOLCHAIN=auto make agent-check`.

## Independent security review task

1. Reconcile the previous review's findings against current runtime, settings, signup, and contract changes.
2. Trace the concrete production graph and inspect security boundaries: enumeration, browser/origin/CSRF, region, timing, proof use, races, cancellation, erasure, sessions, last backup, and fail-closed behavior.
3. Run focused unit, database/Redis/mail-worker, settings persistence, and browser integration evidence, including delayed-code delivery and consumption with immediate paths enabled.
4. Fix any blocking/high issues with regression tests, then update the review document with current evidence.
5. Run required repository gates, commit, push, and complete the Weft task.
