# Recovery readiness and rollout compatibility

1. Inspect pending contact verification, ordered business eligibility, readiness and owner setup gates.
2. Clear verification on destination replacement; make explicit false decisions immutable; keep latest ordered owner eligibility separate from readiness and preserve legacy behavior only when no ordered head exists.
3. Add a fresh-passkey non-owner setup gate requiring a current Cloud-bound decision plus a second passkey or unused saved account recovery code; preserve current membership/session fencing.
4. Add real PostgreSQL regressions for destination replacement, pending/active factors, non-owner readiness and legacy rollout. Document and test terminal invalidation status.
5. Regenerate SQL/OpenAPI outputs, run repository and integration tests, review the diff, commit, pull with rebase, push, then complete the Weft task.
