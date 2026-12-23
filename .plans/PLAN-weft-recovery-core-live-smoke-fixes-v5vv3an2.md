# Core recovery security review

## Scope

Review the assigned Core surfaces for recovery decision ordering and invalidation, locked commit rechecks, readiness and role separation, authenticator lifecycle, and signup/session boundaries. Focus on the MFA removal path called out by the operator.

## Review steps

1. Trace recovery eligibility/readiness, settings changes, factor state, and signup/session enforcement against the recovery OpenSpec and existing tests.
2. Add regression coverage before changing any vulnerable behavior, including concurrent or transactional factor removal where feasible with the real local database.
3. Make the smallest owning implementation fix, retaining all existing coverage and caller behavior for accounts without recovery protection.
4. Run targeted Go tests and relevant integration/security tests; inspect API/OpenAPI route wiring and report exact evidence.
5. Commit and push the task result without staging unrelated pre-existing screenshot changes.
