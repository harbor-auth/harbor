---
title: Route account recovery safely in production
status: proposed
created: 2026-12-18
---

# Proposal: Route account recovery safely in production

## Problem

Harbor Core has the regional recovery implementation, but production ingress
and runtime configuration do not yet provide a safe end-to-end route from the
Cloud portal. The existing public `/recovery` ingress route targets management
directly. New Cloud recovery operations require the hot service's authenticated
regional proxy, while the public recovery page and legacy compatibility paths
and the signed-in security settings belong on management. Routing a broad
prefix to either service can bypass the required proxy or break a path that
serves both a cancellation preview and a confirmation mutation.

Production activation also depends on Cloud eligibility and token
introspection, private-TLS communication from hot to management, and migration
compatibility. Enabling only one side or rolling back to an older Core image
could expose an incomplete recovery journey or weaken existing accounts.

## Proposed change

- Add a chart configuration switch that defaults to disabled and keeps every
  recovery production route and runtime setting inactive until explicitly
  enabled by the operator.
- Route each supported public recovery API method and exact path through hot's
  authenticated regional reverse proxy to management. Strip any caller-supplied
  proxy credential and inject the shared credential only inside hot.
- Route recovery pages, legacy recovery endpoints and authenticated
  `/security/recovery/*` settings to management. Route cancellation-link GET
  preview and POST confirmation deliberately, preserving the preview's
  no-mutation behavior.
- Require hot-to-management TLS to validate the private CA, certificate name
  and SNI, and hybrid TLS policy; fail closed on missing trust/configuration,
  and scope network egress to the management service and port.
- Configure the Cloud business client and regional recovery settings only in
  the coordinated production override. Verify current Cloud account
  eligibility and authenticated introspection before Core reports business
  readiness.
- Preserve existing account, membership, recovery-policy and session state
  across rollout and rollback. Retire legacy single-code behavior without
  destructive data migration or a weaker fallback.
- Document operator-controlled activation only after Core image PR #177 is
  merged and deployed in coordination with the Cloud production promotion.

## Scope and rollout

This change defines the Core chart and production configuration contract. The
chart remains safe and disabled by default. It does not deploy workloads,
promote Cloud, access production secrets, or perform live recovery. The operator
will verify the production ingress topology, chart render, proxy TLS and auth,
Cloud eligibility/introspection, and migration/rollback rehearsal before
enabling the scoped production override.

## Non-goals

- Implementing a new recovery protocol, grant system, or Cloud identity model.
- Automatically enabling routes or deploying Core/Cloud as a side effect of a
  chart release.
- Using edge-provided credentials or exposing the shared proxy token to
  browsers, ingress, or Cloud.
- Changing the verified production host (`auth.harborauth.com`) or region
  (`EU`) in the production activation instructions.
