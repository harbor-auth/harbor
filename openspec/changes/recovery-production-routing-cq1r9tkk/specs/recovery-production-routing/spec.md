# Spec: Recovery production routing

## ADDED Requirements

### Requirement: Default-off recovery production activation

The Core Helm chart SHALL keep regional recovery production routing disabled
by default. While disabled, it SHALL NOT emit recovery-only production
activation settings or expose the new public recovery API through the hot
proxy. Enabling recovery SHALL require an explicit operator-provided,
complete, scoped configuration and SHALL NOT deploy or promote Cloud as a side
effect.

#### Scenario: Default chart render

- **GIVEN** chart defaults with no recovery activation override
- **WHEN** the chart is rendered
- **THEN** regional recovery activation is disabled
- **AND** recovery-only Cloud client, regional enablement, and cancellation
  URL settings are absent or inactive
- **AND** the new public recovery API is not routed through hot's proxy

#### Scenario: Incomplete activation configuration

- **GIVEN** recovery is explicitly enabled but required regional, Cloud client,
  cancellation URL, TLS trust, or proxy credential configuration is missing
- **WHEN** chart validation or service startup runs
- **THEN** activation fails closed with a clear error
- **AND** no route falls back to plaintext or unauthenticated management access

### Requirement: Method-aware public recovery routing

When enabled, the public recovery API SHALL reach management only through
hot's authenticated regional reverse proxy. The proxy SHALL support `POST
/recovery/start`, `GET /recovery/status`, `POST /recovery/proof`, `POST
/recovery/replacement/begin`, `POST /recovery/replacement/finish`, `POST
/recovery/acknowledge`, and `POST /recovery/cancel-confirmation`. It SHALL
remove any inbound `X-Harbor-Recovery-Proxy` header before adding the shared
server-side credential. Browser and edge clients SHALL NOT select the proxy
target or provide its credential.

Recovery pages, legacy recovery endpoints, and authenticated
`/security/recovery/*` pages and APIs SHALL route to management under their
existing security controls. Legacy `POST /recovery/begin` and `POST
/recovery/complete` SHALL remain retired and SHALL NOT regain single-code
recovery behavior. Unknown paths or unsupported methods SHALL fail closed.

#### Scenario: Public recovery API request

- **GIVEN** recovery production routing is enabled and a browser sends a
  supported API method and path
- **WHEN** ingress routes the request
- **THEN** it reaches hot, which forwards it to the configured regional
  management service with the server-side proxy credential
- **AND** a browser-supplied proxy credential is discarded
- **AND** the request retains the original public host and required Origin
  context for management validation

#### Scenario: Cancellation link preview

- **GIVEN** a cancellation link for an active recovery request
- **WHEN** an email client performs `GET /recovery/cancel-confirmation`
- **THEN** management serves a confirmation preview without mutating recovery
  state
- **AND** the explicit `POST /recovery/cancel-confirmation` is routed through
  hot's authenticated proxy and performs the confirmation

#### Scenario: Legacy recovery endpoint

- **GIVEN** a client invokes `POST /recovery/begin` or
  `POST /recovery/complete`
- **WHEN** ingress routes the request
- **THEN** management returns the retired endpoint response
- **AND** no recovery credential or replacement passkey is issued

### Requirement: Private TLS and scoped hot-to-management proxy

Hot SHALL connect to a fixed internal management service using TLS that
validates the configured private CA, certificate chain, service hostname and
SNI, and the required hybrid TLS policy. It SHALL use the existing
`MGMT_HOT_PROXY_TOKEN` secret only on the internal proxy request. The token
MUST NOT be exposed to a browser, ingress, public response, or caller-selected
header. Network policy SHALL restrict this proxy egress to the management
service and required port. Missing or invalid TLS material, authentication,
or management availability SHALL fail closed; insecure TLS bypasses and
plaintext fallback are prohibited.

#### Scenario: Private certificate validation fails

- **GIVEN** the management certificate is untrusted, expired, or has a name
  that does not match the configured service identity
- **WHEN** hot forwards a recovery request
- **THEN** the connection is rejected
- **AND** hot returns an unavailable response without retrying insecurely

#### Scenario: Caller attempts proxy credential injection

- **GIVEN** a public request includes `X-Harbor-Recovery-Proxy`
- **WHEN** hot forwards it to management
- **THEN** hot removes the caller value and sets only the configured
  server-side credential

### Requirement: Cloud business eligibility and introspection

Core SHALL determine business recovery eligibility from the authenticated
Cloud business client contract, never from browser-submitted eligibility or
client identifiers. The configured business client SHALL use authenticated
introspection that checks current regional session-version binding and
business readiness. Missing, stale, expired, wrong-client, or unavailable
introspection SHALL fail closed for business authorization. Core SHALL
continue enforcing its persisted recovery policy for personal accounts.

#### Scenario: Business readiness is stale or unknown

- **GIVEN** Cloud presents a token with a missing, expired, stale, or
  wrong-client binding, or Core cannot authenticate the eligibility check
- **WHEN** business recovery or authorization is evaluated
- **THEN** Core withholds business readiness and does not permit a policy
  downgrade

#### Scenario: Eligible owner recovery

- **GIVEN** Cloud confirms current owner eligibility and Core confirms the
  persisted required business protection and qualifying backup
- **WHEN** the authenticated business client introspects the current token
- **THEN** Core reports readiness only for that business client and current
  session version

### Requirement: Migration and rollback preserve recovery safety

Production activation SHALL preserve regional account, membership, recovery
policy, proof, and session semantics. Migration rehearsal SHALL verify the
ordered schema transition and compatibility with the pinned Core image and
approved rollback image. Rollback SHALL NOT reactivate legacy single-code
recovery, treat missing policy as eligible, restore consumed proofs, or weaken
account protection. The chart SHALL remain disabled until these checks pass.

#### Scenario: Missing recovery policy during activation

- **GIVEN** an existing account has missing or incomplete recovery policy
- **WHEN** recovery eligibility is checked during rollout
- **THEN** recovery remains unavailable for that account until policy is
  explicitly established under the existing recovery rules

#### Scenario: Rollback after activation

- **GIVEN** the operator must roll back a coordinated Core/Cloud release
- **WHEN** recovery routes are disabled and the previous release pair is
  restored
- **THEN** stronger persisted policies and session invalidations remain in
  effect
- **AND** the rollback does not enable a legacy weaker recovery path

### Requirement: Operator-controlled coordinated activation

Production recovery SHALL remain disabled until Core image PR #177 is merged,
the operator verifies the pinned image and chart render, the production
ingress topology and TLS/auth contract are verified, and Cloud eligibility,
introspection, migration safety, and rollback readiness pass. Activation SHALL
use the scoped EU production configuration for `auth.harborauth.com` and Cloud
client `harbor-cloud-portal`, with an explicit coordinated Core rollout and
Cloud production promotion. Chart merge alone SHALL NOT activate or deploy
recovery.

#### Scenario: Core image prerequisite is not met

- **GIVEN** Core image PR #177 is not merged or its pinned image is unverified
- **WHEN** an operator prepares a production chart release
- **THEN** recovery remains disabled and Cloud production is not promoted

#### Scenario: Coordinated rollout passes its gates

- **GIVEN** Core image PR #177 and all ingress, TLS/auth, Cloud, migration, and
  rollback checks are verified
- **WHEN** the operator coordinates Core rollout and explicit Cloud promotion
- **THEN** the scoped production override may enable recovery
- **AND** the operator verifies both sides before running live recovery checks
