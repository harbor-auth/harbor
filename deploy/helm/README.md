<!--
SPDX-FileCopyrightText: 2026 Harbor Authors
SPDX-License-Identifier: AGPL-3.0-only
-->

# Harbor Helm chart

A Helm packaging of the reference Kubernetes manifests in [`../k8s/`](../k8s/).
Same two workloads, same security posture — parameterized for reuse across
environments.

- **`harbor-hot`** — stateless, internet-facing OIDC hot path
  (`/authorize`, `/token`, `/jwks`, discovery). HPA-scaled, zone-spread.
- **`harbor-mgmt`** — cluster-internal cold path (passkey ceremonies, user
  enrollment, dashboard/BFF). No Ingress; locked down by NetworkPolicy.

## Layout

```
deploy/helm/
  Chart.yaml            # chart metadata
  values.yaml           # all tunables (image, replicas, secrets, ingress, …)
  templates/
    _helpers.tpl        # name/label/image/secret-name helpers
    NOTES.txt           # post-install guidance + SCAFFOLD reminders
    namespace.yaml      # (namespace.create) PSS-restricted namespace
    serviceaccounts.yaml# (serviceAccount.create) hot + mgmt SAs, no token automount
    configmap-hot.yaml  # PORT, ISSUER, LOGIN_URL, REGION, KMS_KEY_MAP
    configmap-mgmt.yaml # PORT, REGION, WebAuthn and registration URLs
    secret-hot.yaml     # Postgres, Redis, shared user-DEK KEK, admin token
    secret-mgmt.yaml    # Postgres, Redis, shared user-DEK KEK, registration token
    deployment-hot.yaml # 3-replica floor, /healthz probes, preStop drain, hardened securityContext
    deployment-mgmt.yaml# cold path backed by PostgreSQL and Redis
    service-hot.yaml    # ClusterIP 80 -> 8080
    service-mgmt.yaml   # ClusterIP 80 -> 8081 (internal)
    ingress.yaml        # (ingress.enabled) TLS, harbor-hot only
    hpa-hot.yaml        # (hot.hpa.enabled) 3->20 on CPU/mem
    pdb-hot.yaml        # (hot.pdb.enabled) minAvailable 2
    pdb-mgmt.yaml       # (mgmt.pdb.enabled) minAvailable 1
    networkpolicy-hot.yaml  # (hot.networkPolicy.enabled) ingress from controller ns; egress redis/pg/dns
    networkpolicy-mgmt.yaml # (mgmt.networkPolicy.enabled) ingress same-ns; egress pg/dns
```

## Install

```sh
# Render only (review before applying):
helm template harbor deploy/helm/ -n harbor

# Install (creates the namespace):
helm install harbor deploy/helm/ -n harbor --create-namespace \
  --set global.userDekKekSecret="$(openssl rand -hex 32)" \
  --set hot.secrets.databaseUrl='postgres://…' \
  --set hot.secrets.redisUrl='redis://…' \
  --set hot.secrets.adminApiToken="$(openssl rand -hex 32)" \
  --set mgmt.secrets.databaseUrl='postgres://…' \
  --set mgmt.secrets.redisUrl='redis://…' \
  --set mgmt.secrets.initialAccessToken="$(openssl rand -hex 32)" \
  --set hot.issuer=https://auth.your-domain.com \
  --set hot.loginURL=https://auth.your-domain.com/login \
  --set mgmt.authorizeCompleteURL=https://auth.your-domain.com/authorize/complete \
  --set mgmt.registrationBaseURL=https://auth.your-domain.com \
  --set ingress.host=auth.your-domain.com
```

If the namespace already exists, set `--set namespace.create=false`.

## Production checklist (SCAFFOLD)

The defaults render a working topology but are **not** production-ready as-is.
Before a real deployment:

1. **Pin images** — set `hot.image.digest` / `mgmt.image.digest` to immutable
   `@sha256:…` digests (or override `global.image.tag`). `latest` defeats
   rollbacks.
2. **Externalize secrets** — set `hot.secrets.existingSecret` /
   `mgmt.secrets.existingSecret` to Secrets provisioned by a secrets manager
   (Vault / External Secrets Operator) rather than passing values through Helm.
3. **Provision TLS** — the Ingress needs `ingress.tlsSecretName` to exist
   (e.g. via cert-manager).
4. **Align issuer & host** — `hot.issuer` must equal `https://` + `ingress.host`.
5. **Configure both durable stores** — both component Secrets must contain
   non-empty `DATABASE_URL` and `REDIS_URL`; neither binary has an in-memory
   production fallback.
6. **Share the user-DEK KEK** — set `global.userDekKekSecret` once. The chart
   projects that exact value as `HARBOR_KMS_SECRET` into both workloads so data
   wrapped by management can be unwrapped by hot. It is distinct from
   `kmsKeyMap`, which selects regional signing keys.
7. **Configure browser and registration URLs** — set `hot.loginURL`,
   `mgmt.authorizeCompleteURL`, and `mgmt.registrationBaseURL` to absolute
   public URLs, and set `mgmt.webauthn.*` for the same deployment domain.

`helm template … | grep -i scaffold` surfaces the inline reminders, and the
post-install `NOTES.txt` re-checks the most dangerous of these against your
supplied values.

## Gated production recovery rollout

Regional recovery for `https://auth.harborauth.com` is **off by default**.
`deploy/argocd/application.yaml` consumes only `deploy/argocd/values-prod.yaml`;
do not add the recovery override to that automatic Application source. The
separate `deploy/argocd/recovery-prod-override.yaml` is an explicit activation
input with `region: EU`, Cloud client ID `harbor-cloud-portal`, and the HTTPS
cancellation URL. It contains no secret material. Do not apply it until every
gate below has evidence and the operator has approved the activation.

### Gates before activation

1. **Merge and deploy the compatible Core image first.** Confirm Core PR #177
   has merged and its required CI/review checks passed. Verify the signed,
   provenance-checked Core image pin is the one in the production values. Do
   not promote Harbor Cloud before Core is running the compatible image.
2. **Inspect the production ingress and TLS path.** Render the chart with the
   production values and review the exact `/recovery/*` and
   `/security/recovery` rules. Confirm public recovery operations reach hot,
   management settings and legacy endpoints reach management, and the
   cancellation preview and confirmation methods behave as intended. Check
   `auth.harborauth.com` certificate/hostname, ingress-to-service TLS
   verification, backend certificate SAN and SNI, private CA trust, and hybrid
   TLS. Confirm hot-to-management uses the configured private-CA transport
   without an insecure verification bypass, and NetworkPolicy permits only the
   intended management service/port. Confirm browser requests cannot supply or
   override `MGMT_HOT_PROXY_TOKEN`; only hot adds it on its authenticated
   reverse-proxy hop.
3. **Verify Cloud trust and eligibility.** From the production Cloud runtime,
   verify the OIDC client ID is `harbor-cloud-portal`, Cloud can reach the
   expected production issuer, and account eligibility/introspection returns
   the expected result for eligible and ineligible test accounts. Confirm the
   Cloud side is configured to call the supported recovery operations and
   rejects unexpected issuer, audience, or account state. Use test accounts;
   do not put live tokens or secret values in Git or this runbook.
4. **Review database migration state and compatibility.** Before rollout,
   record the production `schema_migrations` version and dirty flag using the
   database operator's approved access. Review the release migrations and
   confirm they are forward-compatible with the currently running Core and
   Cloud versions. Do not reseed or manually edit migration state. If the
   state is dirty or unexpected, stop and resolve it before enabling recovery.
5. **Confirm rollback readiness.** Record the currently deployed image digests
   and production values revision. Ensure the compatible previous Core image
   and Cloud release are available, and understand any migration's rollback
   limits. Recovery is an opt-in feature flag; disabling it does not reverse
   already completed account changes.

### Operator-controlled staged activation

Keep the standard ArgoCD Application on `values-prod.yaml` while collecting
the evidence above. Once approved, the operator may perform a controlled
one-off Helm upgrade using both files, or update the explicitly managed
production release input through the approved operator workflow. For a
reviewable render before activation:

```sh
helm template harbor deploy/helm -n harbor \
  -f deploy/argocd/values-prod.yaml \
  -f deploy/argocd/recovery-prod-override.yaml > /tmp/harbor-recovery-rendered.yaml
```

Inspect the rendered manifests and confirm both component configurations are
enabled and the required proxy credential is referenced from the existing
out-of-band Secrets. Never put the shared token in an override file or command
line. Activate Core recovery first and verify health, expected routes, proxy
authentication, cancellation preview/confirmation, and audit/error signals.
Only after that succeeds should the operator separately promote the compatible
Harbor Cloud release. Keep rollout narrow and monitor eligibility, recovery
completion, and failure rates before expanding use.

### Rollback

If verification fails, stop Cloud promotion immediately. Disable recovery by
reconciling Core with `regionalRecovery.enabled=false` (the normal
`values-prod.yaml` omits the setting and inherits the chart's false default),
then verify the recovery endpoints fail closed while ordinary sign-in remains
healthy. If a binary regression is involved, restore the recorded compatible
Core image pin through the reviewed image-release process. Roll back Cloud
independently to its recorded prior release. Do not assume database changes
are reversible: use the migration-specific recovery plan and preserve the
recorded migration state. Keep the override unapplied until the failure is
understood and all gates have been re-established.
