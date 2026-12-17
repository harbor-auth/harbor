# Owner recovery browser fixture

Run the isolated, real Chromium owner recovery journey from the repository root:

```sh
npm ci --prefix internal/mgmtapi/testdata --ignore-scripts
DATABASE_URL='postgres://agent@127.0.0.1:5432/harbor_recovery_runtime_test?sslmode=disable' \
  REDIS_URL='redis://127.0.0.1:6379/15' \
  go test -tags integration ./internal/mgmtapi -run '^TestOwnerRecoveryBrowserIntegration$' -count=1 -v
```

The test uses the pinned local Playwright dependency and discovers Chrome from `CHROME_BIN`, `google-chrome`, `google-chrome-stable`, `chromium`, or `chromium-browser`. CI uses its installed `google-chrome`. `TEST_DATABASE_URL` may override `DATABASE_URL`; the test fails if neither is set. The fixture creates a temporary PostgreSQL schema, uses the configured Redis URL, and removes the schema when complete.

The test leaves `owner_recovery_before.png` and `owner_recovery_enabled.png` in this directory for QA review.
