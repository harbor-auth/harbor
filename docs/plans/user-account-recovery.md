---
title: Account recovery with email, passkeys, and authenticator apps
status: draft
design_refs: [§3.5, §4, §7.2, §11.1, §11.5, §11.7, §11.6]
targets: [db/migrations/, internal/identity/, internal/webauthn/, internal/mgmtapi/, internal/mfa/, internal/signup/, internal/bff/, internal/oidc/, internal/oidcapi/, web/templates/, api/openapi/]
promoted_to: null
openspec: changes/user-account-recovery
created: 2026-07-22
---

# Account recovery with email, passkeys, and authenticator apps

Keep passkeys for everyday sign-in. If all keys are lost, one regional
recovery request authorizes one replacement. The user then signs in
normally to the same account and connected apps.

## What users see

Offer **Use a passkey from another device** first. With any working key,
sign in immediately, add a new key and retire the missing one in Security.
Reserve **I lost all my passkeys** for these paths.

| What the person still has | What Harbor does |
| --- | --- |
| Email alone, personal account configured for email recovery | Alert immediately, offer cancellation, wait at least 15 minutes from alert acceptance, then send a code. |
| Both preverified inboxes, business owner who chose two-email recovery | Alert both, wait at least 15 minutes, then require a different code from each inbox. |
| Email and an enrolled authenticator app | Verify both codes immediately. |
| Email and a saved account recovery code | Verify both immediately, even if the phone held the passkey and the app. |
| A saved account recovery code and the authenticator app | Verify both immediately, even without inbox access. |
| No valid combination | Explain the remaining options. No support reset or email override. |

**Email recovery** is a disclosed default at personal signup after email
verification. **Protected recovery** offers immediate recovery with any two
different kinds of proof enabled in advance. Two emails or two saved codes
never qualify for immediate recovery. A business owner can also choose
delayed recovery using both verified inboxes. A single inbox is never enough
for a business identity.

Show the valid combinations on opt-in. App enrollment and generating saved
codes are separate from enabling them for account recovery. A personal
user explicitly enables protected recovery after confirming a usable pair.
Offer this choice for an already active authenticator as well. Keep
step-up fallback codes separate. Only active local accounts qualify.
Missing data and loss of a method never relax the policy. Federated users
recover with their provider.

## Business setup before the first tenant

A Harbor Cloud member can use the same personal identity. Enforce protected
recovery on the **whole identity** before organization creation, accepting
membership or returning to a tenant. The registered business client
triggers setup in Core. Once enabled, protection follows the person through
every entry point, including personal sign-in.

1. Let a currently authenticated Cloud account without a membership save
   an organization draft and verify its business contact email without
   creating a tenant. Cloud confirms owner eligibility only for a verified
   contact matching an unfinished draft or a current owner membership.
   If the current token already records ineligibility, start a fresh
   OIDC login and record the new decision on the new token.
2. In Core, explain the policy and request a fresh passkey assertion. After signup,
   start normal sign-in before enrolling an authenticator app. The initial
   signup session cannot enroll it.
3. Verify the primary email and ask for a backup. Offer a spare passkey
   or offline codes. **Business owners can also choose a second verified
   email.** Show **Use both emails for recovery** and explain that
   losing either inbox disables this option. Recommend separate inboxes
   that do not forward to each other. Only enable it by explicit choice
   during Cloud owner setup or later in Security with a fresh passkey check.
4. When two emails are the only backup, offer **Add an authenticator app**
   with **Maybe later** at setup and after recovery. Explain that the app
   plus either inbox skips the wait. Offer a spare key and saved codes in
   Security. Skipping continues normal sign-in. Adding another method leaves
   the two-email option available unless the owner turns it off.
5. On explicit confirmation persist the business requirement, advance the
   policy and session versions, and invalidate pending and verified
   recovery requests. Start fresh Cloud OIDC, replace both portal cookies,
   and resume the saved signup for the same account. Cloud records consent
   and creates exactly one organization only after current Core readiness.
   Disconnecting Cloud cannot
   clear it. Explain that the first release has no self-service downgrade.
6. Require a tested replacement before removing the last qualifying backup.
   If recovery or code exhaustion leaves no qualifying backup, keep protection
   in place. After signing in, repair setup in Security before returning to
   Cloud. A sole owner with neither a working key nor two proofs can be
   locked out.

## Recovery settings

Require a fresh passkey check bound to each settings change, including
passkey removal, code rotation and changes to email, policy or factors.
Verify new addresses before activation, notify the previous contacts and
invalidate affected requests atomically. Enroll the app by scanning its QR
code and confirming a fresh code. Before enabling that active factor for
recovery, check a fresh passkey and bind the consent to the factor and the
policy change. Advance the policy and session versions in the same account
transaction that retires in-flight requests. After personal protected
recovery is enabled, email alone cannot replace a passkey. On an owner
account, adding the app keeps delayed two-email recovery available. Apply
the same policy checks when removing a factor. Pending factors, stale address
verifications and step-up backup codes cannot qualify as recovery backups.

At personal signup, finish enrollment without generating codes if the user
skips and has a verified email policy. Preserve the signup session scope
checks, refresh only that session, and honor its validated continuation.
A recovery session cannot use signup completion. Generate codes only on a
deliberate request, including later in Security with a fresh passkey.
Show a new set once, ask the user to re-enter one code,
consume that code and activate the remaining codes while retiring the old
set atomically. Keep the old set usable if confirmation fails. Store only
salted hashes. Never email passkeys or saved codes. Issue several usable
codes, warn when one remains and offer replacement after use.

Offer one optional backup recovery email, distinct from the primary address.
Require a fresh passkey assertion and confirmation at the new address before
enabling it. When a pending address changes, discard its verification;
the new destination must pass its own challenge before it becomes active.
The user enters their Harbor account email and, if using the
backup, the backup address they can access. Knowing the account email is
enough to identify it for this request even if that inbox is unavailable.
Never display the other address to an unauthenticated requester. Send
alerts and completion notices to both. For a path requiring one email code,
send it only to the selected preverified address. For two-email recovery,
require both addresses and send each its own code. Adding a backup contact
alone never enables two-email recovery.

Keep the backup recovery-only. Exclude it from sign-in identifiers, account
linking, passkey labels, UserInfo, relay addresses and Cloud business contacts.
Encrypt it in the home region and erase it with the account. Either inbox
can cancel a request, including one started through the other address.

## Delayed email recovery

**Business owners using both inboxes** follow the same steps below with
two required destinations. Alert both immediately. Wait at least 15 minutes
from the later of the two mail service acceptances. If either alert fails,
retry until expiry and withhold both codes. Send a different one-time code
to each address and verify both together in the initiating browser.
Either inbox can block the entire request until registration completes.
If either code is missing, the user needs another enrolled path. Never
fall back to one inbox.

**Personal recovery using one inbox** keeps its existing timing.

1. Immediately queue an alert to all verified recovery addresses and surface the
   pending request in Harbor sessions. Start the 15-minute hold when the mail
   service accepts the alert for the address receiving the code. Retry any
   other alert independently. A failed alert to the selected address keeps
   the request on hold until it expires. Restart and retry preserve the hold
   across management replicas. Mail service acceptance can precede mailbox
   delivery, so describe the window without promising when the user sees it.
2. **Block this recovery** opens a confirmation page that works while signed
   out. Opening it leaves the request untouched so link previews are safe.
   Confirmation cancels that request immediately. The link cannot authorize
   sign-in or affect another request. An existing signed-in user can also block
   it from Security.
3. After the hold, deliver a short-lived one-time code only while the request
   is active and still eligible. A code for a canceled request is unusable even
   if a message was already in flight. Cancellation remains effective until a
   replacement passkey is registered, including after code redemption.
4. Verify the code in the browser that started the request. That same
   request becomes eligible to register one replacement passkey. Notify
   both verified addresses after enrollment. App account links stay intact.

A personal account using one inbox can be recovered by someone who controls it if the
request goes unchallenged. The hold gives the owner time to intervene. Delivery
can take longer than 15 minutes. A pending or blocked request leaves existing
passkeys and app access usable. If the other address fails to receive the
alert, nobody may see a warning independent of the mailbox being used for
recovery. This is the availability tradeoff for using a backup when the
primary address is unreachable.

## One recovery request from start to finish

- **Start.** Give generic responses before proof. Never disclose accounts,
  addresses or enrolled methods. Keep one expiring record per attempt in the
  home region. Hash the random value of a dedicated opaque, secure, HttpOnly
  browser cookie. Use it only on recovery endpoints through registration.
  Check origin and CSRF protection on mutations. Bind each email code to
  the account, request, purpose, address and policy. An immediate code
  cannot satisfy a delayed request, even after the policy changes.
  Alert both contacts on every path. Limit guesses, starts and sends across
  requests, browsers and replicas without locking normal sign-in.
- **Verify.** Only one request per account can reach verified status at a
  time. An anonymous start cannot reserve the account or replace another
  request. Lock the account then the request. Check eligibility, policy
  version, expiry and browser. For protected recovery, submit both proofs
  together. Atomically mark verified and consume all required proofs.
  Reject repeated authenticator time steps across activation, step-up and
  recovery. Store keyed verifiers for emailed codes. Expire the request
  after 30 minutes, each emailed code after 10 minutes and registration
  within 5 minutes of proof, always bounded by request expiry. Never
  shorten the hold or extend expiry on resend.
- **Register.** Reuse WebAuthn verification with a single-use challenge
  bound to the request. Repeat the checks under the same locks used for
  cancellation, policy changes and erasure. In one transaction, insert
  one key, retire the previous keys, advance the account session version,
  complete this request, invalidate all siblings and persist audit and
  completion notices for delivery. Whichever commits first wins. A rollback
  allows another challenge within the verified window. A lost success
  response returns the completed result. A verified code stays spent on
  cancellation or expiry. Clear only the recovery cookie after completion
  and require normal sign-in.
- **Isolate signup.** The [signup acknowledgement](../../internal/mgmtapi/recovery.go)
  can currently promote a shared enrollment session. Stop issuing it from
  recovery. Keep the signup gate and validated return destination. Only
  pending accounts may register a first key. Neither acknowledgement nor
  recovery may add another key or authorize an app.

## After replacement

Warn before confirmation that full recovery retires all previous passkeys
and signs the user out across Harbor and Cloud. Anyone with a working key
can use the ordinary add-and-remove flow. Disable a reported lost
authenticator during replacement. Review remaining methods on return.
Pending, expired and canceled recovery never revoke keys or sessions.
Using the last saved code at verification can exhaust the only backup
even if registration is abandoned. In that case Cloud pauses access until
backup setup is repaired. Warn before consuming the final code. A working
passkey still opens Security. Without one or another valid pair the user
can be locked out. Never let an unauthenticated start consume a saved code.

Bind Core sessions, sign-in challenges, authorization codes and refresh
sessions to the account session version at authentication. Reject stale
state on use, including a code exchanged after recovery. Preserve app
connections, pairwise subjects and customer-managed API credentials.
Independent third-party sessions and offline tokens may outlive recovery.

The default Core authorization request lasts five minutes and Cloud login
state lasts ten. Recovery has its own clock. After completion, **Return to
Harbor Cloud** goes to a configured portal entry point for a fresh OIDC
login with new state, nonce and PKCE. Discard the old transaction. Other
apps restart from their own trusted entry points. Never follow an untrusted
return URL or extend a login for the email hold.

## Cloud session contract

Use the same wire contract in both repositories. After a verified OIDC
callback, the confidential business client sends a form-encoded
`POST /business/recovery/eligibility` to Core with HTTP Basic client
authentication, the matching access `token` and `owner_eligible` (true or
false). Require 204 before proceeding. Derive eligibility server-side from
current ownership or a verified, matching and unfinished signup draft
without any existing membership. Recompute it on each callback, including
when contact verification was already satisfied. Keep eligibility immutable
per access token and make retries of the same decision idempotent. A changed
decision requires a fresh OIDC token. Only the latest applicable Cloud
decision for the account can authorize owner setup. A newer denial or
explicit invalidation supersedes an earlier approval without rewriting
the token record or downgrading recovery already enabled. Cloud invalidates
setup eligibility when the verified draft or qualifying ownership stops
matching. Reuse the authenticated eligibility endpoint for a deny-only
invalidation of the previous approval using its bound token. This does not
require a browser login. Expired or stale approvals are already ineffective.
Cloud sends a per-account decision version on both approval and withdrawal.
It keeps the earlier bound token encrypted until the approval expires so
logout cannot prevent withdrawal. Core enforces version order so a delayed
callback cannot restore an earlier approval. Block signup
completion while an invalidation is pending and reconcile failed requests.
Core rechecks eligibility when applying the settings change under the
account lock.
This records setup eligibility only. It cannot grant access, enable recovery,
change contacts or override an existing policy. Require a fresh passkey
and explicit confirmation in Core's `GET /security/recovery` settings flow.
Start a fresh portal login after setup. Authenticated `POST /introspect`
returns `active`, `client_id`, `sub`, `exp` and boolean `business_ready` for
active business tokens. Check active status, freshness, issuer, client,
and the bound subject before using readiness. Explicit false allows only
draft, contact verification and recovery setup for a legitimate new owner,
or security repair for an existing account. Reject missing readiness and
stale or mismatched bindings. Require true before consent or tenant creation
and continue checking current membership independently.

Extend [token introspection](../../internal/oidc/introspect.go) for the
registered confidential business client. Bind its access token to the
session version at authentication using a regional record keyed by token ID
until expiry. Check the current version and account on each call. Reject a
stale version, missing binding, revoked token, wrong client or unavailable
state. Only for a valid business token, return a `business_ready` boolean
reflecting both enforced protection and a usable backup. An owner with
two-email recovery enabled and both addresses verified qualifies even
after skipping the optional prompt. Only count backups the active policy
can use. Owner-only setup eligibility and readiness for an authorized
non-owner are separate checks. Preserve existing Admin access when Core
confirms qualifying protection and Cloud confirms current membership.
An unready Admin may set up qualifying non-owner protection with a tested
spare or confirmed saved set and return after fresh sign-in. Never record
an Admin as Owner to make readiness pass. Expose no factor
details or global identifier.

The business client checks subject, membership and readiness for every
protected human request. The first check after committed recovery rejects
the old session even if notifications are delayed. Machine credentials
remain independent. Keep recovery and business checks gated until both
services support the contract.

## Implementation order and release checks

- [ ] Amend §7.2, §11.1, §11.5, the threat model and
      [signup requirements](../../openspec/changes/public-private-harbor-signup-d81a558e/specs/core/spec.md)
      to describe the email tradeoff, optional saved codes and the business
      requirement. Keep the signup gate until a usable policy is confirmed.
- [ ] Implement and rehearse a coordinated cutover with test accounts.
      Invalidate pre-cutover handoffs, codes, sessions and queued mail.
      Retire legacy single-code routes. Rollback must preserve protection.
- [ ] Test two browsers racing from separate requests and two finishes on
      one request. Exercise cancellation after proof, rollback, response loss,
      erasure, replay, address changes, missing factors and shared limits.
      Verify ordinary passkey sign-in stays usable.
- [ ] Verify an owner can skip the app prompt, recover using both inboxes
      and return to the same tenant. Test staggered alerts, one failed send,
      cancellation from either inbox, reused or missing codes and a changed
      address. Check that adding the app allows immediate recovery.
- [ ] Test the 15-minute boundary, expired codes, link previews, failed
      alerts, restart and duplicate delivery. Exercise all three fast
      combinations, lost-phone and no-inbox cases, code rotation and
      backup isolation. Confirm regional erasure and user-visible audit.
      Keep addresses, codes and cancel links out of logs and mail tracking.
- [ ] Run Core with isolated persistent storage, local mail capture, rendered
      ingress and a business client fixture. Test fresh login, setup, expiry,
      replacement, stale tokens, outages, restore and subject continuity.
- [ ] Run strict OpenSpec validation, repository checks, recovery integration
      tests and end-to-end tests before release.

For the follow-up release, reproduce the production smoke failures in
regression tests. Personal email recovery already passed live. Test a fresh
Cloud signup through verification, both fresh sign-ins and one organization
creation without app enrollment. Test after recovery that the same owner
returns to that organization and stale access is rejected. Verify a newer
ineligible decision blocks an earlier setup approval. Exercise
protected personal recovery with an active app and later code creation after
skipping signup codes. Rehearse rollback and rerun the full production
journey with real mail after the paired changes are deployed.

[OpenSpec recovery contract](../../openspec/changes/user-account-recovery/specs/core/spec.md)


## Follow-up compatibility contract

- Keep the existing confidential-client form POST to
  `/business/recovery/eligibility` and HTTP 204. For the follow-up Cloud
  client, send `operation=record`, the matching access `token`, explicit
  `owner_eligible`, and a positive decimal `decision_version`.
- Send `operation=invalidate` with the previous approval's bound access
  `token` and the new `decision_version`. The operation is deny-only
  and idempotent. It cannot create or advance a positive approval. An
  expired or session-stale approval is already ineffective. Require the
  same confidential client and validate the binding. Keep Cloud's
  reference encrypted through expiry, independently of portal logout.
- Cloud allocates and persists versions in order per issuer-bound account.
  Core stores the latest version per regional account and confidential
  client, rejects older decisions, and accepts only identical retries at
  the same version. Records are immutable per access token. Recheck the
  current approved version at settings commit. Stale Cloud writes must
  never restore approval. Block signup completion while withdrawal is
  pending and retry idempotently. Roll out the additive Core contract
  before updating Cloud. Legacy request compatibility must never overwrite
  a versioned decision or bypass current readiness or session status.
- Keep owner setup eligibility and business readiness separate. A current
  Admin with qualifying non-owner protection may use the existing Cloud
  permissions while owner-only setup still requires owner eligibility.
  Check current membership separately. Do not expose new tenant access
  from the signup exception or weaken existing live session verification.
