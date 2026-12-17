# Recovery settings, signup choices, and owner setup

1. Trace the existing recovery protocol, BFF session/CSRF gates, TOTP step-up, signup handoff, template loading, and OpenAPI contracts.
2. Add caller-scoped recovery settings and change operations backed by existing factors/address/recovery stores; require recent WebAuthn assertion for sensitive changes and fail closed where dependencies are absent.
3. Add BFF security settings page and routes/forms for recovery policy, verified backup addresses, recovery-code rotation, and key removal.
4. Add signup disclosures and optional recovery-code choice, preserving account access with a usable policy; create an owner setup path with two-address protection and authenticator Maybe later states.
5. Update OpenAPI and signup spec; add focused handler/service and rendered-page tests.
6. Run targeted tests, repository gates including `make agent-check`, document local run/visual QA in task result, then commit and push.
