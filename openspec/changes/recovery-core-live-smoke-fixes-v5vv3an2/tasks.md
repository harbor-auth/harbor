# Tasks: Recovery core live smoke fixes

## Policy and eligibility

- [x] Store ordered immutable per-token owner eligibility and deny-only
      invalidation, then recheck the current decision at commit.
- [x] Keep eligibility and recovery readiness separate; validate confirmed
      backup methods and active authenticator factors.
- [x] Reset pending email verification when the destination changes.

## Recovery factors and signup

- [x] Require fresh passkey confirmation for authenticator recovery consent
      and factor removal, while retaining delayed two-email recovery.
- [x] Complete signup safely when saved recovery codes are skipped, and
      support deliberate later issuance and rotation.
- [x] Cover positive, negative, race, stale-session, and personal hold flows.

## Integration and delivery

- [x] Exercise the Core business HTTP contract through isolated local wiring
      with real local persistence and captured mail as relevant.
- [x] Verify browser flows through deployed local application wiring.
- [x] Validate this OpenSpec change and pass required CI before squash merge.
