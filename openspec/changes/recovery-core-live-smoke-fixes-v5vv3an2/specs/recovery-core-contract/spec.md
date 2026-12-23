# Recovery Core HTTP contract

This focused release change follows the canonical account recovery plan in
[`docs/plans/user-account-recovery.md`](../../../../../docs/plans/user-account-recovery.md)
and the full recovery requirements in
[`user-account-recovery`](../../user-account-recovery). It records only the
incremental Core and Cloud contract needed by this follow-up.

## ADDED Requirements

### Requirement: Business recovery decisions are ordered and rechecked

Core SHALL record owner eligibility decisions in token order. A later
ineligible decision SHALL invalidate prior eligibility, and an earlier
decision SHALL NOT restore it. Core SHALL recheck the current decision when
recovery setup commits. Eligibility SHALL remain distinct from recovery
readiness.

#### Scenario: An older eligible decision cannot override a later denial

**Given** a token has an eligible business recovery decision
**And** Core records a later ineligible decision for that token
**When** a request attempts to commit business recovery setup
**Then** Core rejects the stale eligible decision
**And** Cloud cannot create or resume access from it

#### Scenario: An eligible non-owner completes protected recovery setup

**Given** a business user is eligible for protected recovery but is not an owner
**When** the user confirms a qualifying backup and setup commits
**Then** Core marks recovery ready for that identity
**And** Core does not grant owner rights

