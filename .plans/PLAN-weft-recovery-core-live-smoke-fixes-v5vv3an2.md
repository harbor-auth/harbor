# Confirm recovery code replacement and guard signup completion

1. Trace the existing recovery settings intent, saved-code persistence, signup acknowledgement, BFF session scope, and browser coverage.
2. Add test-first coverage for staged rotation (codes remain usable until one new code is confirmed) and skip acknowledgement eligibility.
3. Reuse the passkey-bound intent to store only salted hashes temporarily, then atomically consume one submitted new code, activate the remaining set, retire old codes, and advance versions.
4. Restrict skip completion to a current eligible enrollment session with verified email recovery; ensure recovery-scoped and ineligible requests cannot refresh session scope or create rows.
5. Update Security and signup UI to display codes once and require typed confirmation before finalizing; run focused persistence and browser tests plus repository checks.
