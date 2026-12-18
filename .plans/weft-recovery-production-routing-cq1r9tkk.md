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
