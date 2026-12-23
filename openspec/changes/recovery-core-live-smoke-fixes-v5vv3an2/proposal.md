# Proposal: Recovery core live smoke fixes

## Problem

The live recovery follow-up exposed gaps between the account recovery policy,
business owner eligibility, authenticator enrollment, signup completion, and
the deployed Core and Cloud contract. These gaps could leave a user with
incorrect recovery readiness or stale authorization after a policy change.

## Proposed solution

- Record business owner eligibility per token in order, allow only deny-only
  invalidation, and recheck the latest decision when setup commits.
- Separate business eligibility from recovery readiness. Require real
  confirmed or tested backups and count only active authenticator factors.
- Require a fresh passkey confirmation before enabling an authenticator for
  account recovery or removing a recovery factor. Preserve the delayed
  two-email owner option and the existing personal recovery default.
- Let signup finish without generating saved recovery codes when the user
  skips. Issue or rotate codes later only after deliberate confirmation.
- Exercise the Core HTTP contract through isolated local persistence and
  captured mail, and keep the Cloud caller compatible with the same contract.

## Scope

This change covers the Core account recovery service and routes, business
eligibility contract, recovery settings, signup completion, and the tests and
user-facing copy required to verify those flows. It does not change recovery
policy by granting generic access or weakening existing proof requirements.

## Acceptance

Strict OpenSpec validation and required CI pass. Local HTTP tests exercise the
business eligibility and readiness contract using real local Postgres and
Redis with captured mail where applicable. Browser flows use the actual local
application wiring. The PR is squash-merged only after all required checks
pass.
