# Post-quantum transport and signing

Harbor already encrypts protected user fields and wraps their data keys with
AES-256-GCM. The post-quantum change protects key agreement on controlled
network links and adds ML-DSA-44 signing to the OIDC issuer. It uses the existing
OpenBao-backed wrapping and rotation for signing keys, with signing performed
in the Harbor process. Certificates for TLS endpoints still use the configured
classical PKI. WebAuthn registration offers ML-DSA first and accepts the
standard classical algorithms supported by existing authenticators.

## Production cutover prerequisites

- Prepare the PostgreSQL 18 data directory before applying the platform
  manifest. Use an offline PostgreSQL major-version upgrade or restore into a
  new volume. Retain the prior volume and encrypted backup and validate the
  application roles, migrations, and row counts on the replacement. Restore
  to `/var/lib/postgresql/data/pgdata-18` on the mounted volume. Preserve the
  existing `/var/lib/postgresql/data/pgdata` directory for rollback. The
  workload requires a prepared PG18 directory when the PG16 directory exists.
- Generate an age hybrid recovery identity with `age-keygen -pq` in operator
  storage. Put its public `age1pq1…` recipient in the `recipient` key of the
  `harbor-backup-recipient` ConfigMap in the `harbor` namespace. The backup
  job needs the public recipient and the signed backup image digest.
- Publish and pin the matching application images in both repositories.
  Harbor Core and Harbor Cloud must switch together. During the cutover,
  hold automatic sync until the new images and configuration are ready.
  Deploy the matching platform, ingress, application, and Cloud resources
  in the same maintenance window. Harbor Cloud's existing private DNS must
  resolve `auth.harborauth.com` to the WireGuard peer for port 30081.
- Verify that each active relying party accepts an ML-DSA-44 ID token and
  can read its AKP public key from the issuer's JWKS. Include those relying
  parties in the sign-in checks after switching the issuer.
- Confirm Cloudflare uses certificate-verified HTTPS and hybrid key agreement
  to the origin. The Traefik origin accepts TLS 1.3 with
  `X25519MLKEM768`. Its public listener forwards over certificate-verified
  HTTPS to the ingress-nginx routes on a loopback-only listener. Keep the
  public client-to-Cloudflare policy in the zone settings.

At startup, an issuer configured for ML-DSA-44 retires live ES256 signing keys
and promotes a new ML-DSA key in one database transaction. Previously issued
ES256 tokens expire for Harbor immediately because their keys leave the live
set. External verifiers can retain a stale key for their configured JWKS
cache lifetime.

## Verification

Record the negotiated key-exchange group on the origin, the Harbor application
listeners, OpenBao, PostgreSQL, and Redis. Probe the origin, application
listeners, PostgreSQL and Redis with a classical-only client and confirm they
reject it. OpenBao 2.6 still permits classical clients at its listener. Test
that Harbor refuses to send requests to an OpenBao listener offering only a
classical group. Probe the origin from an allowed
network. Check Harbor Cloud's OIDC callback and management API over the
private connection. Exercise signup, a passkey login, token exchange,
UserInfo, and signing-key rotation. The discovery document and JWKS should
show the active ML-DSA-44 key, and a relying party should verify the issued
token using that public key.

Restore an encrypted PostgreSQL dump into an isolated database with the
offline age identity. Check a known record and exercise a Harbor startup
against the restored database and its matching OpenBao state. An OpenBao
Raft snapshot is separately necessary for recovery. Encrypt any exported
snapshot to the same offline recipient before moving it off-host. Older
backups need their original keys and restore procedure. Inspect the external
auto-unseal connection and any offsite backup jobs before including them in a
post-quantum coverage claim.

Watch the Redis leaf certificate expiration and restart the Redis workload
after cert-manager projects a renewal. Redis loads the certificate at startup.

See the [backup guide](../../deploy/backup/README.md) for storage and retention.
