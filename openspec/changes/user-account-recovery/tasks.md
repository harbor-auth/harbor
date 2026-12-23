# Tasks: Account recovery with email, passkeys, and authenticator apps

## 1. Policy and enrollment

- [ ] Amend DESIGN to describe the email-only policy, protected recovery,
      the backup address, the business requirement and the inbox risk.
      Update the signup requirement to allow a confirmed policy without codes.
- [ ] Add regional recovery policies and request state. Require a fresh
      passkey and a tested spare key or confirmed offline codes for business.
      Accept two preverified addresses instead for owners who choose this
      option. Verify owner eligibility with Cloud. Offer a skippable app
      prompt at setup and after recovery. Persist protection across clients.
- [ ] Use one recovery request and opaque browser cookie from proof entry
      through recovery-only WebAuthn registration. Keep the login cookie out
      of recovery and require ordinary sign-in after replacement.
- [ ] Retire single-code recovery and share policy checks across all routes.
      Serialize account-wide proof and finish. Commit one key, invalidate
      siblings and old passkeys, advance session version and queue notices.
- [ ] Add a recovery settings screen with fresh passkey verification for
      changes, backup address confirmation and factor lifecycle notifications.
      Enable confirmed code creation and atomic rotation after signup.

## 2. Faster recovery

- [ ] Expose additional passkey enrollment and authenticator-app setup in
      Security. Make saved codes optional for new signups with a usable policy.
- [ ] Support each pair of email, saved code and authenticator. Count each
      kind once and keep step-up codes separate.
      Bind proofs to account and request, enforce shared rate limits, and
      persist accepted authenticator time steps to reject replay.

## 3. Delayed email recovery

- [ ] Add a recovery entry point and deliver immediate alerts to verified
      addresses. Persist acceptance times. Wait at least 15 minutes from
      acceptance for the selected personal inbox or the later of the two
      acceptances for a business owner using both inboxes.
- [ ] Implement cancel confirmation from email and signed-in Security.
      Serialize cancellation against enrollment and invalidate any unused proof
      or verified request. Keep existing passkeys and sessions usable.
- [ ] Send each required address its own distinct code. Add bounded guesses,
      expiry, same-browser redemption and delivery retry handling. Verify
      both owner codes together. No downgrade if either fails.

## 4. Business access and prelaunch cutover

- [ ] Bind sign-in, authorization and refresh state to the session version.
      Extend authenticated business introspection with current state and
      `business_ready`. Test expired, stale, unknown and wrong-client tokens.
- [ ] Implement the authenticated eligibility and introspection contract.
      Validate live identity before readiness. Allow only the bounded
      draft and contact steps while unready, recompute owner eligibility
      on fresh OIDC, and resume the same draft after setup revokes the
      earlier session. Check readiness and membership separately.
      Test a local business client, expired return, fresh login, and old
      tokens against running Core with isolated persistence.
- [ ] Rehearse activation and rollback on local fixtures. Verify restored
      sessions and old mail cannot re-enable weak recovery. Document the
      release owner's separate coordinated activation and pilot checks.

## 5. Release verification

- [ ] Verify no downgrade via personal settings, app disconnect or old APIs.
- [ ] Verify signup acknowledgement, management, and app authorization
      reject the recovery cookie. Verify stale signup or
      recovery state cannot activate erased accounts or add multiple keys.
- [ ] Exercise pending, delayed, expired, canceled and restarted requests.
      Verify link previews, delivery failures, cancellation after issuance
      and redemption, replay, and cross-browser and cross-account rejection.
- [ ] Test two-email owner signup and recovery with the app prompt skipped.
      Check one failed alert, staggered acceptance, one code submitted twice,
      cancellation from either address and immediate recovery after app setup.
- [ ] Exercise all three immediate pairs, lost phone and backup privacy.
      Verify an unverified address cannot receive a code.
- [ ] Race two requests across replicas. Verify one winner, audit, preserved
      app connections and rejection of old sessions after completion only.
      Verify subject continuity, re-enrollment after exhaustion and outages.
- [ ] Run strict OpenSpec validation, repository checks and recovery
      integration and end-to-end tests with a local mail capture service.
