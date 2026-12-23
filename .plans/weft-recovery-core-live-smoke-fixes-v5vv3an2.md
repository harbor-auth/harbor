# Exercise Core recovery through isolated real local wiring

## Scope

- Correct integration fixtures to distinguish an authenticator that was merely used from an activated, opted-in TOTP factor.
- Require the signup skip guard to verify the exact active, verified primary recovery contact in storage, and test positive and negative paths without promoting recovery or renewal sessions.
- Run relevant Core and tagged real-local recovery tests with isolated local Postgres/Redis and captured mail, then record HTTP request/status evidence.

## Validation

- Confirm regression tests fail before the production query change.
- Run focused Go integration tests and the required tagged recovery suite.
- Keep test inboxes isolated and do not access production.
