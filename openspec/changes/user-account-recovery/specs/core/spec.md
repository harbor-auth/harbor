# Spec: User account recovery

Defines delayed personal and business email recovery, protected recovery with two proofs,
business eligibility and the ordinary passkey sign-in that follows replacement.

## ADDED Requirements

### Requirement: REQ-006 Delayed recovery with one personal email address

Harbor SHALL send an immediate alert to the account's verified recovery addresses when an eligible request starts. The alert SHALL contain a token scoped to canceling that request. Harbor SHALL wait at least 15 minutes from mail service acceptance of the alert for the selected recovery address before sending a code to that address. Only personal accounts whose policy permits a single inbox SHALL be eligible for this path.

#### Scenario: A pending request completes the hold

**Given** the mail service accepted the alert for an active email-only recovery request
**When** at least 15 minutes have elapsed and the request is still active and eligible
**Then** Harbor sends a short-lived, single-use code to the verified address
**And** only the browser that started the request can verify the code and continue to replacement-passkey registration

#### Scenario: The owner blocks the request from the email

**Given** an active email-only recovery request
**When** the owner opens the cancellation link and confirms cancellation
**Then** Harbor cancels that request immediately without requiring sign-in
**And** the request cannot verify any issued code or register a passkey
**And** existing passkeys and sessions remain usable

#### Scenario: A link preview opens the cancellation page

**Given** a recovery alert containing the cancellation link
**When** an email client previews the link without submitting the confirmation
**Then** the request stays active

#### Scenario: The first alert fails or policy requires another method

**Given** the alert has yet to be accepted by the mail service or the account requires protected recovery
**When** a requester attempts recovery with one inbox alone
**Then** Harbor issues no single-inbox recovery code and does not mark the request verified

### Requirement: REQ-007 Immediate recovery with two different pre-enrolled methods

Harbor SHALL accept any two distinct kinds of proof enabled before the request on a protected account. The kinds are a code sent to a verified email address, a saved account recovery code, and a code from a confirmed authenticator app. Harbor SHALL consume both proofs and verify the same browser-bound request atomically. It SHALL reject a reused authenticator time step across activation, step-up and recovery. MFA fallback codes SHALL NOT satisfy account recovery. App enrollment SHALL require a fresh passkey assertion and validation of a current app code.

#### Scenario: The user lost the phone holding both the passkey and app

**Given** the user previously enabled saved account recovery codes
**When** the user presents a valid emailed code and an unused saved code for this request
**Then** the user may register one replacement passkey immediately
**And** can retire the lost authenticator during recovery

#### Scenario: The user has their authenticator app

**Given** the app was confirmed for recovery before the request
**When** a fresh app code is presented with either an emailed code or a saved account recovery code
**Then** one replacement is permitted without the hold
**And** the saved-code combination requires no inbox access

#### Scenario: An immediate email code cannot satisfy the delayed path

**Given** an email code issued for a two-proof request
**When** someone submits it for another request, address, purpose or policy version
**Then** the code is rejected and cannot shorten the hold

#### Scenario: Two addresses or two saved codes cannot skip the hold

**Given** a protected account using the immediate path
**When** the user presents only email proofs, only saved codes, only an app code or a previously accepted time step
**Then** no immediate replacement is authorized

### Requirement: REQ-008 Optional backup recovery address

Harbor SHALL allow a signed-in user with a fresh passkey assertion to add one backup recovery address. Harbor SHALL verify that address before making it eligible. The same recovery policy SHALL apply to either verified address. Harbor SHALL alert both addresses and send a code only to each address required by the chosen path. The requester using a backup SHALL supply both the account email and the backup address. An unauthenticated response SHALL NOT reveal the other address or whether a backup is registered.

#### Scenario: Primary inbox is unavailable

**Given** the chosen path requires only one inbox and the user has verified a backup recovery address
**When** the user starts recovery with the backup address and satisfies the configured policy
**Then** Harbor lets the user recover the same account

#### Scenario: Backup email privacy

**Given** the user verifies a recovery-only address
**When** an app requests identity information or Cloud updates its business contact
**Then** the backup address is excluded from identity claims, passkey labels, account matching and business contact updates
**And** it is erased with its owner's regional account

### Requirement: REQ-009 Recovery settings and policy changes

Harbor SHALL show the configured recovery policy to signed-in users and SHALL require a fresh passkey assertion to change it or change recovery addresses or enrolled factors. A relevant change SHALL invalidate pending recovery requests. Signup SHALL allow the user to finish without saving recovery codes when a usable recovery policy is configured.

#### Scenario: An enrolled factor changes before enrollment

**Given** a recovery request was verified under the account's former policy
**When** an authorized user changes the configured policy or relevant recovery address or factor before a replacement passkey is registered
**Then** the prior request cannot register a passkey

#### Scenario: A personal user adds protection

**Given** a personal user who previously selected email recovery
**When** they confirm the switch to protected recovery using an app or saved codes
**Then** no email-only request remains usable and the UI lists the valid combinations

#### Scenario: The user skipped codes at signup

**Given** a user proves control of a passkey in Security
**When** they create or rotate account recovery codes
**Then** Harbor shows the set once and activates it after consuming one confirmation code
**And** any old set remains valid until activation and is replaced atomically

### Requirement: REQ-010 One request and one replacement passkey

Harbor SHALL use the same opaque recovery cookie from proof verification through WebAuthn registration. At registration, it SHALL check the current account, policy, browser binding, expiry and request state. Harbor SHALL atomically insert one credential and mark the request completed. Only a subsequent normal passkey assertion SHALL establish a full session.

#### Scenario: Two registrations race on the same request

**Given** two otherwise valid registration operations use the same verified recovery request
**When** both operations race to commit
**Then** at most one credential is registered and the request cannot be used again

#### Scenario: Two browsers begin separately

**Given** two requests for the same account on different replicas
**When** verification or registration operations race
**Then** at most one request becomes verified at once
**And** successful registration invalidates all other outstanding requests in the same commit
**And** an anonymous start cannot displace a verified request or block ordinary sign-in

#### Scenario: Cancellation after proof or a failed commit

**Given** a verified request
**When** cancellation, policy change or account erasure commits before registration
**Then** registration fails and no new credential or success notice is created
**And** a rolled-back registration alone permits retry with a fresh challenge before expiry
**And** retry after committed success cannot register another key

### Requirement: REQ-011 Eligibility and rollout

Only active local accounts with an explicit policy SHALL use these paths. Missing policy data or factors SHALL NOT enable email-only recovery. All serving replicas SHALL enforce these checks before activation. Harbor SHALL retire legacy single-code recovery and invalidate obsolete enrollment sessions. Rollback SHALL preserve stronger policies.

#### Scenario: A protected user has access to one inbox only

**Given** the only remaining proof is control of one email address
**When** a claimant requests recovery from the personal site or a legacy API
**Then** Harbor cannot authorize replacement even after 15 minutes

### Requirement: REQ-012 Business protection follows the identity

Harbor SHALL require a verified primary address, protected recovery and a qualifying backup before signaling readiness to the registered business client. A tested spare passkey or confirmed offline codes qualify. For business owners, enabled two-email recovery with both addresses verified also qualifies. Core SHALL persist that requirement on the identity and prevent downgrade through settings, disconnection, factor removal or an alternate client. Setup SHALL require fresh passkey authentication. Activating protection SHALL invalidate pending requests, earlier authentication state and unprotected recovery paths.

#### Scenario: The user signs up for a business using a personal identity

**Given** a personal identity configured for email alone
**When** it enters business setup
**Then** business access waits for explicit confirmation and backup verification
**And** personal recovery using just the inbox can no longer replace a passkey after activation

#### Scenario: The replacement leaves no qualifying backup

**Given** a protected user who has completed recovery
**When** the user signs in with the replacement passkey
**Then** Security allows them to establish a new backup
**And** business access stays paused until they do
**And** no setting can remove the last qualifying backup without confirming a replacement

#### Scenario: A user spends the last backup code and abandons registration

**Given** the user's only remaining backup is a final saved code
**When** the user confirms the warning, verifies both proofs and later cancels or times out
**Then** that code stays spent, existing keys and sessions have not been revoked and Cloud pauses business access
**And** a valid passkey still allows the user to repair their backup in Security
**And** a failed proof or anonymous start cannot spend a code

### Requirement: REQ-013 Session invalidation and return to Cloud

Harbor SHALL atomically retire previous passkeys, change the account session version, record completion and queue notifications on full replacement. Earlier browser sessions, challenges, authorization codes and refresh sessions SHALL fail when checked. The confidential business client's authenticated introspection SHALL check the token's original session version against current regional state and report `business_ready` only for valid business tokens. No other client SHALL receive recovery information. A return to Cloud SHALL start a new login at a configured destination.

#### Scenario: An authenticated browser survives on a lost phone

**Given** a Cloud access token and an unfinished login issued before replacement
**When** recovery commits
**Then** the next business introspection of the old token returns inactive and the old login cannot issue a new token
**And** a pending or canceled request alone has no such effect

#### Scenario: The original login expires during recovery

**Given** the original authorization and Cloud login expired during the email hold
**When** the user completes registration and chooses the trusted return destination
**Then** fresh sign-in preserves the original issuer and pairwise subject
**And** the old state, nonce, callback and PKCE values are never reused

### Requirement: REQ-014 Delayed two-email recovery for business owners

Harbor SHALL allow a business owner to opt into recovery with a distinct primary and backup address verified before the request. Cloud SHALL establish eligibility through authenticated owner onboarding or a current owner membership. A fresh passkey assertion and explicit choice SHALL be required. A backup contact alone SHALL NOT enable this path. Core SHALL recommend an authenticator app at setup and after recovery when both emails are the only backup. Dismissing the recommendation SHALL NOT delay or restrict business access.

#### Scenario: The owner skips the app

**Given** an owner has confirmed both addresses and enabled two-email recovery
**When** they choose **Maybe later**
**Then** Core reports business readiness without requiring a spare passkey, saved codes or an authenticator app
**And** no single inbox can authorize recovery through any client

#### Scenario: Both alerts are accepted at different times

**Given** Harbor immediately sends an alert to each required address
**When** the second alert is accepted
**Then** Harbor waits at least 15 minutes from that acceptance before sending either code
**And** if either alert remains unaccepted no code is sent before expiry
**And** a restart or retry cannot reduce the wait

#### Scenario: Both codes authorize a single replacement

**Given** the hold has elapsed and the request remains eligible
**When** Harbor sends a different short-lived code to each verified address
**Then** only both valid codes submitted together in the original browser for that request allow one replacement
**And** one missing code, the same code twice or codes from different requests fail
**And** cancellation confirmed from either inbox before registration commits permanently invalidates that request

#### Scenario: An owner adds the recommended method

**Given** an owner has enabled two-email recovery
**When** the owner confirms an authenticator app for recovery
**Then** an app code plus a code from either verified address permits immediate recovery
**And** the delayed two-email option remains available unless the owner disables it

### Requirement: REQ-001 Single-use, salted-hash saved recovery codes

The system SHALL persist recovery codes only as salted SHA-256 hashes in a
`recovery_codes` table, show each plaintext code to the user exactly once, and
NEVER persist the plaintext. Each code MUST be single-use: consuming a code is
atomic and a consumed or unknown code MUST be rejected.

#### Scenario: Only a hash is stored

**Given** recovery codes are generated for a user
**When** the `recovery_codes` rows are inspected
**Then** each row holds a salted hash and no plaintext code is present

#### Scenario: A code is single-use

**Given** a valid unused recovery code
**When** it is consumed a second time
**Then** the second attempt is rejected and grants nothing

### Requirement: Fresh eligibility and recovery readiness

Cloud SHALL validate issuer, client, active state, expiry and bound subject
before applying readiness. The exception allowing a genuine first-time signup
to save its draft and verify its current contact before readiness SHALL apply
only to an explicit unready result and SHALL give no tenant access.
Cloud SHALL derive owner eligibility for a fresh
token from a verified, matching, unfinished draft without membership or a
current owner membership. A newer ineligible decision or an authenticated,
deny-only invalidation of the prior bound approval SHALL supersede earlier
setup approval. Core SHALL reject out-of-order decisions and recheck current
eligibility before committing owner setup. After Core invalidates the old session, Cloud
SHALL require fresh OIDC and resume the same draft from server-side state.
Consent and tenant creation SHALL require current readiness. Existing
tenant access SHALL separately require live membership.

#### Scenario: A new owner resumes a verified draft

- **Given** a new user has verified the contact for an unfinished draft
- **When** the user completes owner protection and starts fresh Cloud sign-in
- **Then** Cloud SHALL resume the same draft and create at most one organization after current readiness is confirmed

### Requirement: REQ-002 Fallback authenticators

The system SHALL allow a user to register additional passkeys and a hardware
security key via the shipped WebAuthn path as independent recovery factors, so
losing one authenticator does not lock the account.

#### Scenario: A second authenticator recovers the account

**Given** a user with two registered passkeys who loses one
**When** the user authenticates with the remaining passkey
**Then** the user regains access without needing a recovery code

### Requirement: REQ-003 Recovery remains separate from sign-in and signup

A recovery cookie SHALL identify a browser-bound request to recovery endpoints only. It SHALL NOT establish a signed-in session or use the account-wide signup flag to control recovery. Existing sessions remain usable while recovery is pending. An unverified, expired, canceled or completed request SHALL NOT register a passkey.

#### Scenario: The caller uses the recovery cookie on a different surface

**Given** the browser holds a verified recovery request
**When** the browser uses only its recovery cookie to acknowledge signup, generate saved codes, change settings or authorize an app
**Then** Harbor denies the operation

#### Scenario: Invalid proof

**Given** a requester submits an invalid or exhausted code
**When** Harbor evaluates the proofs
**Then** the request remains unverified and cannot register a passkey

### Requirement: REQ-004 Rate-limited, audited, region-pinned, no enumeration

The system SHALL rate-limit recovery attempts, pin them to the user's region,
meter them aggregate-only, and emit `user-audit-trail` events for begin /
success / failure. Recovery endpoints MUST NOT reveal whether a given user or
code exists, and no code MUST satisfy a different user.

#### Scenario: Recovery attempts are audited

**Given** a recovery attempt (success or failure)
**When** the attempt completes
**Then** a corresponding `auth.recovery_*` event is recorded in the user's audit trail

#### Scenario: No cross-user code

**Given** a recovery code belonging to user `A`
**When** user `B` presents it
**Then** it does not satisfy `B`'s recovery

### Requirement: REQ-005 Saved code entropy ≥128 bits and DB-stored recovery attempt lockout

The system SHALL generate saved recovery codes with at least 128 bits of entropy each
(so salted SHA-256 at rest is adequate), and SHALL enforce per-user attempt
lockout from regional DB state — never derived from metrics or counters.

#### Scenario: Codes carry sufficient entropy

**Given** a batch of generated recovery codes
**When** their entropy is measured
**Then** each code carries at least 128 bits of entropy

#### Scenario: Lockout is enforced from DB state

**Given** repeated failed recovery attempts for a user
**When** the attempt threshold is exceeded
**Then** regional database state limits further recovery attempts across all browsers and replicas
**And** ordinary passkey sign-in stays available
