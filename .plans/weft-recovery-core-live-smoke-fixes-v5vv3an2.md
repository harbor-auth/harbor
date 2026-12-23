# Separate owner setup eligibility from Core business readiness

1. Inspect the ordered eligibility decision SQL and existing integration-test database helpers.
2. Change versioned invalidation to advance the current account/client decision head as deny-only using the previously approved immutable token record, preserving account locking and idempotent retries.
3. Add a real PostgreSQL integration regression for approval, same-token withdrawal/retry, lower-version rejection, and readiness denial.
4. Review readiness and owner-setup eligibility gates within the assigned files, run focused tests and repository checks, then commit, rebase, and push.
