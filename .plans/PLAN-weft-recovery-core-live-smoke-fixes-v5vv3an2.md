# Task plan: fresh passkey consent for recovery authenticator changes

1. Inspect the recovery policy, owner settings, TOTP factor lifecycle, SQL transactions, and existing tests.
2. Add regression tests for fresh passkey consent, active versus pending TOTP, policy/request/session atomicity, factor removal safeguards, and races.
3. Implement the smallest transaction-safe policy change and guards using existing recovery and MFA paths.
4. Run relevant Go tests and broader checks required by repository guidance.
5. Commit and push the task changes, then mark the Weft task complete.
