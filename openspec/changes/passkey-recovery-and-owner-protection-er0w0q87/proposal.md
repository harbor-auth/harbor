# Proposal: Account recovery with email, passkeys, and authenticator apps

## Problem

People who lose a passkey may have access to their inbox or a previously
enrolled authenticator app, while a saved recovery code may be unavailable.
Harbor currently has a saved-code recovery endpoint and an enrollment-only
session. Authenticator apps are available for MFA, with separate verification
for sign-in step-up.

## Proposed solution

- Offer ordinary sign-in with any working passkey first. Personal signup
  can use delayed email recovery after disclosing the inbox risk. Alert
  immediately, support cancellation and wait at least 15 minutes from
  mail service acceptance before sending the code.
- Offer protected recovery with any two different methods enabled in
  advance from email, an authenticator app and offline account codes.
  A verified backup address counts as email. Notify both addresses.
- Require protection on the entire identity of each Cloud business user.
  A tested spare key or confirmed offline codes qualify. Business owners
  may instead verify a second email and opt into using both addresses.
  Alert both, wait 15 minutes after both alerts are accepted and require
  distinct codes from both inboxes. Offer the app as a skippable way to
  recover faster during setup and after recovery. Check readiness
  through authenticated token introspection for the business client.
- Use one regional request and browser cookie through replacement. Full
  replacement retires old keys and sessions. Restart login from the
  trusted app entry point.

## Scope and rollout

This is a prelaunch breaking change. Rehearse the cutover with isolated
fixtures and retire old recovery paths. Preserve account
links and Cloud memberships. Align the design and signup specifications
before implementation. Exclude employer-managed recovery, SMS, social
recovery and operator resets.

## Non-goals

- No support or operator recovery override.
- No SMS, social, employer-managed, or cross-region recovery.
- No production activation, credential use, or live user changes in this
  implementation scope. Coordinated activation and pilot remain release work.

## Acceptance

Verify the lost-phone and lost-inbox paths, timing, cancellation,
cross-browser races, recovery settings and invalidation of business tokens using a local relying party fixture.
An owner can skip the prompt and use both verified inboxes. A single
inbox can never restore a business identity, including through personal
sign-in.
