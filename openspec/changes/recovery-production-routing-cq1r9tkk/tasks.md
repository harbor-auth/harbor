# Tasks: Recovery production routing

## Chart contract

- [ ] Add a recovery production routing setting defaulting to disabled; gate
  route/config emission and require complete configuration only when enabled.
- [ ] Render explicit public recovery API path/method routing through hot and
  route recovery pages, legacy endpoints, and `/security/recovery/*` to
  management. Preserve GET cancellation preview and POST confirmation semantics.
- [ ] Configure the hot-to-management proxy target, private CA, certificate
  name/SNI, hybrid TLS, and narrowly scoped egress. Keep the shared proxy token
  server-side and reject caller-supplied token injection.
- [ ] Add scoped Cloud client, regional enablement, and absolute HTTPS
  cancellation URL configuration with no production secret values in Git.

## Verification

- [ ] Validate disabled and enabled chart renders, including that disabled
  output has no recovery activation configuration and no new public API route.
- [ ] Test route precedence and all supported methods against the production
  ingress controller semantics; verify unknown paths fail closed.
- [ ] Test proxy credential replacement, TLS trust-chain and hostname/SNI
  validation, hybrid TLS requirement, timeout/error behavior, and deny insecure
  fallbacks.
- [ ] Verify Cloud eligibility and business token introspection for eligible,
  ineligible, stale, expired, wrong-client, missing-binding, and unavailable
  cases; confirm local personal policy remains enforced.
- [ ] Rehearse migrations and Core rollback compatibility with isolated
  fixtures; confirm no account, membership, policy, or session downgrade.

## Operator-controlled activation

- [ ] Wait for Core image PR #177 to merge; verify the pinned Core image and
  rendered default-off chart before preparing the scoped EU production
  override for `auth.harborauth.com` and `harbor-cloud-portal`.
- [ ] Have the operator verify real ingress topology, private CA/certificate,
  proxy TLS/auth, Cloud eligibility/introspection, and rollback readiness.
- [ ] Coordinate Core rollout and explicit Cloud production promotion; enable
  recovery only after both sides pass readiness checks. Keep deployment and
  live email verification under operator control.
