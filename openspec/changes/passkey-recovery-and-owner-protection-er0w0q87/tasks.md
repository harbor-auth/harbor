# Tasks: Account recovery with email, passkeys, and authenticator apps

## Prerequisites

Implementation SHALL remain gated until both Core and the business client
support this contract. The first implementation task must import and reconcile
the scoped plan commit before feature code begins. Database changes must use
explicit migration files and generated queries must follow `make codegen`.

## Implementation

- [ ] Amend the design and signup contract for personal inbox risk, optional
      saved codes, the whole-identity business requirement and the two-inbox
      owner option.
- [ ] Add regional recovery policy and request persistence in
      `db/migrations/0028_account_recovery.{up,down}.sql`. Require fresh passkey confirmation for policy and factor
      changes; preserve a usable business backup and allow a skippable app
      prompt during setup and after recovery.
- [ ] Implement one browser-bound request from proof entry through one
      recovery-only WebAuthn replacement. Retire legacy single-code recovery,
      serialize account-wide proof and finish, invalidate sibling requests,
      old passkeys and stale session state, and queue audit and notifications.
- [ ] Implement personal delayed email and owner two-email flows with
      acceptance-based waits, independent alert retries, request cancellation,
      distinct codes, bounded expiry and no one-inbox downgrade.
- [ ] Implement Security settings, verified recovery-only backup address,
      authenticator lifecycle, optional saved-code creation and atomic code
      rotation while preserving existing sign-in paths.
- [ ] Bind sessions, challenges, authorization codes and refresh state to the
      account session version. Add authenticated business eligibility and
      introspection contracts; keep readiness checks gated until both services
      support them.
- [ ] Rehearse coordinated cutover and rollback with local fixtures. Document
      the paired pilot as a release follow-up; do not activate against live
      users in implementation.

## Tests

- [ ] Exercise the personal 15-minute boundary, failed alerts, link previews,
      cancel after proof, expiry, resend, replay and browser binding with local
      mail capture and isolated persistent storage.
- [ ] Exercise all three immediate mixed-method pairs, backup privacy,
      optional codes, code rotation and authenticator time-step replay.
- [ ] Exercise owner setup with the app prompt skipped, staggered two-alert
      acceptance, either-inbox cancellation, distinct code enforcement, no
      one-inbox fallback and fast recovery after app enrollment.
- [ ] Race two requests across replicas and two finishes on one request;
      cover rollback, lost success response, erasure, address change and
      shared limits. Confirm ordinary passkey sign-in remains available.
- [ ] Test signup acknowledgement and recovery-cookie isolation, policy
      downgrade rejection, stale token rejection, fresh Cloud login,
      membership/readiness separation, subject continuity and outages using a
      local business relying-party fixture.
- [ ] Verify recovery addresses, codes and cancel links are absent from logs
      and mail tracking; verify regional erasure and user-visible audit.

## Validation

- [ ] Run `openspec validate passkey-recovery-and-owner-protection-er0w0q87 --strict`.
- [ ] Run repository gates, including `make agent-check`, plus focused Core,
      browser and end-to-end recovery checks before release.
