# Plan: recovery production routing OpenSpec change

## Objective

Specify a default-off, operator-controlled production route for the already
implemented recovery feature, including the public API proxy, authenticated
settings, private TLS, eligibility checks, and safe activation after Core image
PR #177.

## Work

- Review current Core ingress, Helm defaults, recovery handler routes, TLS
  helpers, and the existing account-recovery OpenSpec change.
- Add the OpenSpec proposal, design, task checklist, and recovery production
  routing delta specification under
  `openspec/changes/recovery-production-routing-cq1r9tkk/`.
- Validate the change with strict OpenSpec validation, commit it on the assigned
  canonical branch, rebase from origin, and push.

## Safety constraints

- Leave recovery production activation disabled by default; do not deploy or
  access cluster or secret material.
- Do not allow browser input to set the shared proxy credential.
- Do not activate until Core image PR #177 and operator-controlled coordinated
  Core/Cloud rollout prerequisites are satisfied.

## Task 8: Register protected recovery operations

- Add the configured regional proxy token to the public recovery operations handler.
- Mount public recovery operations only when regional recovery is enabled; retain retired legacy endpoints and authenticated recovery settings.
- Remove the BFF cancellation preview route and test the protected GET/POST cancellation flow through the registered handler.
- Run focused Go tests, commit, rebase from origin, and push.

## Task 8: Default-off recovery Helm configuration

1. Add a top-level `regionalRecovery.enabled` switch (false by default), with hot management URL and management cancellation URL settings.
2. Wire enablement and the Cloud business client ID to Hot; wire enablement and cancellation URL to Management. Require service TLS when recovery is enabled, use the internal management Service DNS name, and keep the shared proxy token in Secrets only.
3. Require the shared proxy token when either Cloud integration or recovery is enabled, and add only Hot-to-Management pod-port egress when recovery is enabled.
4. Extend Helm contract checks for default-off and enabled TLS/secret/policy wiring; run focused Go and chart validation, then commit and push.

## Task 2: Route recovery APIs and security settings

- Replace the broad `/recovery` management prefix with exact routing for legacy signup recovery endpoints and regional recovery operation endpoints.
- Send regional operations, including cancellation preview and confirmation, to Harbor Hot; retain `/recovery` landing and legacy signup APIs on Harbor Mgmt.
- Route `/security/recovery` and its authenticated subpaths to Harbor Mgmt.
- Extend rendered ingress contract assertions for exactness, methods, destinations, and legacy compatibility; update deployment topology documentation.
- Run focused contract tests and relevant chart render checks, then commit and push.
