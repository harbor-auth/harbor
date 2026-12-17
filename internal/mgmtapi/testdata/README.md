# Owner recovery browser fixture

Run the isolated, real Chromium owner recovery journey from the repository root:

```sh
PATH="$HOME/.local/weft-tools/bin:$PATH" GOTOOLCHAIN=auto PLAYWRIGHT_SKIP_BROWSER_GC=1 \
  TEST_DATABASE_URL='postgres://agent@127.0.0.1:5432/harbor_recovery_runtime_test?sslmode=disable' \
  REDIS_URL='redis://127.0.0.1:6379/15' \
  go test -tags integration ./internal/mgmtapi -run '^TestOwnerRecoveryBrowserIntegration$' -count=1 -v
```

The test uses the global Playwright Node package (`npm root -g`) and the worker's preflight Chromium at `/usr/local/lib/playwright-browsers/chromium-1243/chrome-linux64/chrome`. Set `PLAYWRIGHT_NODE_PATH` or `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to use alternate test-only installs. The fixture creates a temporary PostgreSQL schema, uses the configured isolated Redis DB, and removes the schema when complete.

The test leaves `owner_recovery_before.png` and `owner_recovery_enabled.png` in this directory for QA review.
