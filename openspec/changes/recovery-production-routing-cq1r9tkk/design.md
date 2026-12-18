# Design: Default-off regional recovery routing

## Routing contract

The production hostname remains `auth.harborauth.com` in the EU region. With
the recovery routing switch disabled, the chart must render the existing safe
route set and must not emit recovery-only Cloud client, regional enablement, or
cancellation URL configuration. The production override may set
`BUSINESS_CLIENT_ID` to the Cloud production client
`harbor-cloud-portal`, enable `REGIONAL_RECOVERY_ENABLED`, and provide an
absolute HTTPS cancellation URL only after the coordinated activation gate.

When enabled, use method-aware exact routes for the new public recovery API
contract: `POST /recovery/start`, `GET /recovery/status`, `POST
/recovery/proof`, `POST /recovery/replacement/begin`, `POST
/recovery/replacement/finish`, `POST /recovery/acknowledge`, and `POST
/recovery/cancel-confirmation`. These requests reach hot first, then hot's
regional reverse proxy forwards them to management and supplies the
`X-Harbor-Recovery-Proxy` credential. The proxy removes any value supplied by
the inbound request before setting its own. The browser never receives or
chooses that credential.

`GET /recovery/cancel-confirmation` remains a management-served confirmation
preview page. It performs no state change; only the explicit POST confirms
cancellation. Keep the public recovery page on management. Route signed-in
`/security/recovery` pages and APIs directly to management under the BFF
session and CSRF protections. Keep legacy `POST /recovery/begin` and `POST
/recovery/complete` on management only to return their retired/gone response;
they must not be proxied to a replacement or create a recovery session. No
catch-all `/recovery` route may shadow the exact method-aware API routes.

The ingress controller's method/path matching and precedence must be verified
from the actual production controller and rendered configuration; Kubernetes
path Prefix rules alone cannot express HTTP method matching. Where the
controller cannot safely express method-aware exact routing, use explicit
path routing to hot for the API endpoints and enforce the allowed method at
the proxy/application boundary. Route preview/page paths and legacy paths to
management explicitly. Unknown recovery paths fail closed and must not fall
through to an unrelated hot endpoint.

## Private proxy transport

Hot's proxy target must be an absolute internal management URL with a fixed
service DNS name. Configure the HTTP transport with the mounted private CA,
certificate verification enabled, and a server name matching the management
service certificate and SNI. Apply `transporttls.RequireHybrid` to the
transport's TLS configuration. Missing CA, invalid certificate, wrong SNI,
TLS negotiation failure, absent proxy credential, or management failure
returns an unavailable error without bypassing verification or retrying over
plaintext. Do not use `InsecureSkipVerify` or accept a caller-selected target.

Reuse the existing `MGMT_HOT_PROXY_TOKEN` secret. Hot injects it only on the
service-to-service request after deleting the inbound header. Management
validates the token and the expected request contract. NetworkPolicy allows
hot egress only to the management Service on its configured TLS port for this
proxy path, while preserving separately required existing egress. Do not open
an internet-wide or namespace-wide proxy path to satisfy recovery.

## Cloud eligibility and introspection

Cloud is authoritative for whether an identity is an eligible business
account. Core must verify owner/setup eligibility or current membership using
the authenticated Cloud business client contract; browser-submitted flags,
client IDs, or stale eligibility caches cannot authorize business recovery.
The Cloud production client ID is configured only in the scoped production
override. The business client must use authenticated token introspection that
checks the token's original regional session-version binding and current
business readiness. Missing, expired, wrong-client, stale, or unavailable
introspection fails closed for business authorization. Personal recovery
eligibility remains governed by Core's persisted local policy.

Cloud authorization and membership checks must continue after recovery. Core
must not report business readiness until the identity has the required
business protection and eligible backup method. Recovery completion invalidates
stale sessions according to the existing regional recovery contract; the
relying party starts a fresh authorization from its trusted portal entry point.

## Migration and rollback safety

The route/configuration change is additive and default-off. Existing recovery
tables and persisted policies remain region-bound and are not rewritten,
backfilled to a weaker policy, or dropped as part of activation. Before
enabling production, rehearse the current migration chain on isolated
production-shaped fixtures, verify migration lock/ordering and restore
compatibility, and confirm both new and rollback Core images can safely read
the resulting schema. Do not assume a down migration can restore spent proofs,
retired credentials, or erased recovery requests.

Rollback disables the new routes/configuration and restores the previous
Core/Cloud release pair only through the operator's coordinated procedure.
It must preserve stronger account recovery policy and session invalidation;
there is no rollback to legacy single-code recovery or a path that treats
missing policy as eligible. If compatibility or readiness checks fail, keep
activation disabled and pause promotion.

## Activation gate

The chart defaults remain disabled. The operator may prepare a scoped
production values override but must not apply it until Core image PR #177 has
merged and the operator has verified the pinned image and chart render. Before
activation, verify production ingress method/path precedence, private CA and
service certificate name/SNI, hybrid TLS handshake, proxy auth and header
replacement, restrictive NetworkPolicy, Cloud business eligibility and
authenticated introspection, migration safety, and rollback readiness.
Then coordinate the Core rollout with explicit Cloud production promotion.
Run the approved live recovery/email checks only after both sides are serving
the intended release; the change itself does not trigger deployment.
