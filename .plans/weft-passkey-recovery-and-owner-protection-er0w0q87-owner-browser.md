# Owner recovery controls and browser journey

1. Trace the existing owner recovery and MFA browser APIs, rendered templates, and runtime integration fixtures.
2. Make the owner settings page present a clear, stateful second inbox verification and explicit two-email opt-in, with a nonblocking authenticator recommendation and a return path after sign-in.
3. Exercise the actual owner controls in Chromium with WebAuthn support and verify persistence after reload; retain backend coverage for captured mail, cancellation, and proof-to-replacement binding.
4. Run focused tests and `PATH=$HOME/.local/weft-tools/bin:$PATH GOTOOLCHAIN=auto make agent-check`; commit and push the focused change.
