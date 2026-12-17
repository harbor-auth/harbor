---
title: Account recovery with email, passkeys, and authenticator apps
status: draft
design_refs: [§3.5, §4, §7.2, §11.1, §11.5, §11.7, §11.6]
targets: [db/migrations/, internal/identity/, internal/webauthn/, internal/mgmtapi/, internal/mfa/, internal/signup/, internal/bff/, internal/oidc/, internal/oidcapi/, web/templates/, api/openapi/]
promoted_to: null
openspec: changes/passkey-recovery-and-owner-protection-er0w0q87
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

Show the valid combinations on opt-in. Enabling an app or account codes
for recovery switches a personal user to protected recovery after explicit
confirmation. Ask before using an existing MFA app for recovery.
Keep step-up fallback codes
separate. Only active local accounts with an explicit policy qualify.
Missing data and loss of a method never relax the policy. Federated users
recover with their provider.

## Business setup before the first tenant

A Harbor Cloud member can use the same personal identity. Enforce protected
recovery on the **whole identity** before organization creation, accepting
membership or returning to a tenant. The registered business client
triggers setup in Core. Once enabled, protection follows the person through
every entry point, including personal sign-in.

1. Explain the policy and request a fresh passkey assertion. After signup,
   start normal sign-in before enrolling an authenticator app. The initial
   signup session cannot enroll it.
2. Verify the primary email and ask for a backup. Offer a spare passkey
   or offline codes. **Business owners can also choose a second verified
   email.** Show **Use both emails for recovery** and explain that
   losing either inbox disables this option. Recommend separate inboxes
   that do not forward to each other. Only enable it by explicit choice
   during Cloud owner setup or later in Security with a fresh passkey check.
3. When two emails are the only backup, offer **Add an authenticator app**
   with **Maybe later** at setup and after recovery. Explain that the app
   plus either inbox skips the wait. Offer a spare key and saved codes in
   Security. Skipping continues normal sign-in. Adding another method leaves
   the two-email option available unless the owner turns it off.
4. On explicit confirmation persist the business requirement, invalidate
   pending recovery, advance the session version and require fresh
   authentication for Cloud. Enforce the requirement on every API
   and settings route. Disconnecting Cloud cannot
   clear it. Explain that the first release has no self-service downgrade.
5. Require a tested replacement before removing the last qualifying backup.
   If recovery or code exhaustion leaves no qualifying backup, keep protection
   in place. After signing in, repair setup in Security before returning to
   Cloud. A sole owner with neither a working key nor two proofs can be
   locked out.

## Recovery settings

Require a fresh passkey check bound to each settings change, including
passkey removal, code rotation and changes to email, policy or factors.
Verify new addresses before activation, notify the previous contacts and
invalidate affected requests atomically. Enroll the app by scanning its QR
code and confirming a fresh code.

Personal users can skip saved codes at signup and create or replace them
later in Security. Show a new set once, ask the user to re-enter one code,
consume that code and activate the remaining codes while retiring the old
set atomically. Keep the old set usable if confirmation fails. Store only
salted hashes. Never email passkeys or saved codes. Issue several usable
codes, warn when one remains and offer replacement after use.

Offer one optional backup recovery email, distinct from the primary address.
Require a fresh passkey assertion and confirmation at the new address before
enabling it. The user enters their Harbor account email and, if using the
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
false). Return 204 on success. Derive eligibility server-side from current
ownership or confirmed new owner onboarding without an existing membership.
Bind it to that token's verified identity and client. Make retries idempotent.
This records setup eligibility only. It cannot grant access, enable recovery,
change contacts or override an existing policy. Require a fresh passkey
and explicit confirmation in Core's `GET /security/recovery` settings flow.
Start a fresh portal login after setup. Authenticated `POST /introspect`
returns `active`, `client_id`, `sub`, `exp` and boolean `business_ready` for
active business tokens. A valid but unready user can complete setup. Reject
stale or missing bindings. Check readiness and membership separately.

Extend [token introspection](../../internal/oidc/introspect.go) for the
registered confidential business client. Bind its access token to the
session version at authentication using a regional record keyed by token ID
until expiry. Check the current version and account on each call. Reject a
stale version, missing binding, revoked token, wrong client or unavailable
state. Only for a valid business token, return a `business_ready` boolean
reflecting both enforced protection and a usable backup. An owner with
two-email recovery enabled and both addresses verified qualifies even
after skipping the optional prompt. Cloud confirms owner eligibility
during owner setup or from current ownership through its authenticated
integration. Never infer it from a browser field. Expose no factor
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

Before activation the release owner must rehearse the full two-service
journey including mail delivery, fresh return to the same tenant, rollback
and session rejection. With recovery paused, protect existing test owners
using their original keys before enabling recovery. These are rollout
checks separate from implementation acceptance.

[OpenSpec recovery contract](../../openspec/changes/passkey-recovery-and-owner-protection-er0w0q87/specs/core/spec.md)

## Task 1: Enforce session versions and expose authenticated business contract

1. Trace session-version storage and current OIDC code/challenge/refresh validation.
2. Bind authorization codes and access tokens to the shared regional account version; reject stale code and refresh use.
3. Add authenticated business recovery eligibility and business readiness to introspection.
4. Update OpenAPI and focused tests, including client isolation and fail-closed state.
5. Run relevant Go tests and repository gates, then commit and push.

## Task 10: Regional recovery runtime wiring

### Objective
Resolve the production wiring blocker for regional browser recovery while preserving the explicit disabled rollout gate. Back the seven management operations with regional persistence, connect mail delivery and wire the published OIDC contract in the runtime graph.

### Steps
1. Map recovery SQL, WebAuthn registration verification, mail delivery, activation gate and OIDC contract wiring.
2. Implement a concrete region-bound RecoveryProtocol with transactions, durable budgets and proof/replacement state transitions.
3. Connect the real mail worker/dispatcher and recovery handlers at the management and hot-path composition roots.
4. Add isolated database/Redis/local-mail runtime regression coverage for routes, proof consumption and replacement races.
5. Run focused tests and repository gates, commit and push to the shared Weft branch.

## Task 11: Make recovery settings, enrollment and browser journeys functional end to end

- Trace settings API/persistence, fresh passkey checks, ownership and current templates.
- Implement the authenticated GET /security/recovery journey and connect supported actions to production handlers.
- Add isolated regression coverage and run browser preflight, relevant tests and repository gates.
- Commit and push to the shared feature branch.

## Task 16: Authenticated owner recovery browser fixture

### Goal

Add a runnable integration-only real Chromium journey for the authenticated owner recovery settings page using isolated PostgreSQL/Redis, a loopback TLS origin, the real BFF session middleware and management handlers, captured local mail, and Chromium's virtual WebAuthn authenticator. Retain screenshots and the command for downstream QA.

### Approach

1. Reuse isolated schema, signup enrollment, owner recovery, and mail worker setup patterns from `internal/mgmtapi/signup_integration_test.go`.
2. Construct the real management HTTP routes behind BFF session middleware; seed only initial active account/session/passkey and current owner eligibility; serve the page over loopback TLS.
3. Drive the rendered settings page with Playwright and Chromium CDP. Complete contact verification and fresh passkey confirmation through real browser requests.
4. Verify persisted owner policy/readiness, exercise Maybe later, save screenshots, and document the test command. Run the journey and `make agent-check` before committing.
