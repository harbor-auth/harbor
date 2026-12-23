# Signup recovery codes task plan

1. Trace signup completion, recovery code generation, validated session scope, and existing passkey-confirmed Security actions.
2. Add failing regression tests for skipping code generation, safe session refresh and continuation, plus deliberate Security issuance/rotation with fresh passkey confirmation.
3. Implement through existing recovery and MFA paths with atomic replacement and direct user-facing wording.
4. Run relevant Go tests and inspect rendered copy in all changed templates.
5. Commit and push the task, then mark the Weft task complete.
