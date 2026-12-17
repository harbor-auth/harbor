# Regional recovery runtime wiring

## Objective
Resolve the production wiring blocker for regional browser recovery while preserving the explicit disabled rollout gate. Back the seven management operations with regional persistence, connect mail delivery and wire the published OIDC contract in the runtime graph.

## Steps
1. Map recovery SQL, WebAuthn registration verification, mail delivery, activation gate and OIDC contract wiring.
2. Implement a concrete region-bound RecoveryProtocol with transactions, durable budgets and proof/replacement state transitions.
3. Connect the real mail worker/dispatcher and recovery handlers at the management and hot-path composition roots.
4. Add isolated database/Redis/local-mail runtime regression coverage for routes, proof consumption and replacement races.
5. Run focused tests and repository gates, commit and push to the shared Weft branch.
