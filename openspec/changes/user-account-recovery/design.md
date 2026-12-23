# Design

## Two policies

Allow delayed email recovery for a personal account that chooses it.
Confirming protected recovery enables any pair of different pre-enrolled
proof types from email, an authenticator app and offline account codes.
Two addresses never qualify for immediate recovery. Keep backup addresses recovery-only.
Separate backup verification from sign-in, identity sharing and business
contact verification.

For the business client, pin protected recovery on the whole identity.
Require a primary verified address and a tested spare key or confirmed
offline codes. Business owners may instead verify a distinct second
address and explicitly enable delayed two-email recovery. Cloud confirms
owner eligibility server-side from a verified, matching, unfinished signup
draft for an account with no membership or from current owner membership.
Keep this decision immutable per token. Use fresh OIDC after contact
verification when an earlier token is ineligible, and again after the
Core policy change advances the session version. Resume the same saved
draft from the bound account. Validate identity before readiness. A valid
unready account can save a draft and verify contact, while consent and
completion require current readiness.
Keep the enabled choice on the account. Adding a backup address alone
cannot change recovery policy. Recommend an authenticator app at setup
and after recovery with a visible **Maybe later** option. Skipping leaves
business access intact. Reject removal of the last qualifying backup.
If none remain, restore setup through fresh passkey sign-in.

## A single recovery request

Store the configured policy and one record per recovery request in the
account's home region. Keep account, browser binding, required destinations, policy
version, eligibility timestamps and proof status on that record. The
request's dedicated opaque browser cookie stays the same from start through
replacement. Store a hash of its random value. The request expires after a
fixed 30-minute window. Email codes last up to 10 minutes and registration
up to 5 minutes, bounded by request expiry. When the required
proofs pass, consume them and mark that request verified with a short
registration deadline atomically. Use the existing TOTP factor, with accepted
time steps recorded atomically across setup, step-up and recovery.

The cookie is accepted only by recovery endpoints. It creates no BFF login
session and cannot authorize signup acknowledgement, factor management or
OIDC. Existing signup and signed-in passkey flows keep their entry points.
Keep signup setup gated until there is a usable policy and preserve its
validated return destination. Skipping saved codes finishes eligible
personal signup without issuing codes. Support later issuance in Security.
Limit the signup registration handoff to
pending accounts.
Bind the recovery WebAuthn challenge to the request and reuse verification.
In one transaction, check the active account, current policy, browser,
request status and expiry, then insert one credential and complete the
request. Clear the recovery cookie and require ordinary passkey sign-in.
Lock the account before the request for proof, enrollment, cancellation,
policy changes and deletion. Enforce at most one verified request per
account. Anonymous starts cannot supersede another request. Completion
retires old passkeys, invalidates all sibling requests, advances the
session version and queues notices and audit atomically. A rolled-back
registration can retry with a fresh challenge until expiry. A repeated
finish after commit returns the existing outcome.

## Delivery and cancellation

Alert both verified addresses. For personal single-email recovery start
the 15-minute wait when the selected alert is accepted. For two-email
recovery start it when both alerts have been accepted. Persist acceptance
times across retries. Withhold all codes while a required alert is missing.
Either inbox can cancel the entire request.

Send each required address a different expiring code. Bind each keyed
verifier to its address, request, policy and purpose. Require both codes
together in the original browser for two-email recovery. Mixed-method
pairs skip the delay. An immediate code cannot satisfy a delayed request.

Confirmation from the email link can cancel only its own request. Opening
the link performs no mutation. Any code delivered after cancellation is
unusable. A pending request leaves existing passkeys and sessions usable.
Record recovery events regionally and notify users when a replacement
passkey is added. Confirm a saved-code set by consuming one entry before
replacing the old set. Rate-limit recovery separately from normal login.
Bind each emailed code to the exact request and purpose. A canceled or
expired verified request never restores spent codes. Warn before consuming
the final saved code. Exhausting the only backup pauses business access
until repair, even if the session itself remains valid.

## Cloud session checks

Use the version at authentication for browser state and token issuance.
Advance it on protection activation and replacement. A stale challenge,
code or refresh request cannot become current by finishing later.
For the confidential business client, keep the token ID to version binding
in-region until token expiry. Extend authenticated introspection with
`business_ready` for this client alone. Check current state on every
request. Reject missing bindings and stale sessions. Cloud checks both
the verified subject and business readiness at each authorization, then
checks membership locally. Its portal no longer mints tenant API keys.

Start a fresh authorization from the trusted portal after replacement.
Preserve issuer and pairwise subject. Core outage pauses human portal
access. Independent third-party sessions have their own lifetimes.
