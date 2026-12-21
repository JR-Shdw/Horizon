# Upgrade to the crypto-agility release

## Standalone vault

With the default policies, users keep their credentials and the audit log
continues using its existing signing policy. A standalone upgrade requires
neither HA configuration nor a certificate rotation.

1. Check that you have a recent PostgreSQL backup with a tested restore.
   If needed, take an encrypted `pg_dump` and preserve any file-based audit
   archives. The UI export covers only part of the vault. [Backup and restore](backup-restore.md)
2. Keep `RH_AUDIT_SIGNATURE_ALGORITHM=auto` if you use the default. Upgrade
   the application against its existing database and volumes. For a container
   deployment, recreate the services from the target release. For a native
   installation, update the API dependencies and Rust extension from that same
   release. [Container procedure](https://github.com/JR-Shdw/Horizon/blob/main/docs/DEPLOYMENT.md#10-updates)
   · [Native procedure](https://github.com/JR-Shdw/Horizon/blob/main/docs/INSTALL-NATIVE.md#10-upgrade-procedure)
3. Confirm schema application in the API startup logs. The SQL migration runs
   in place, adds three nullable HA columns and widens the audit signature
   length constraint. It preserves existing data and requires no dump/import.
4. If the vault restarts sealed, unseal it using your usual credentials.
   Confirm that `GET /readiness` returns HTTP 200 and run
   `rhorizon audit verify` with an authorized account.

## Migrate stored secrets

The default KV storage profile, `xchacha20-aesgcm`, keeps existing values
and new writes readable by the previous release. The other supported profiles
are `aesgcm-xchacha20`, `aesgcm-aesgcm` and `xchacha20-xchacha20`.
The first name selects the cipher for the value, the second for its data
encryption key (DEK). They denote AES-256-GCM and XChaCha20-Poly1305.
This setting covers static secrets and their retained versions.

1. Restore a recent full PostgreSQL backup to a separate database. Check a
   current value, a retained version and `rhorizon audit verify`. Keep that
   recovery point and the credentials needed to unseal it.
2. Upgrade every API, native extension and custodian under the default policy.
   Older binaries cannot read rows written with the optional profiles. Also
   upgrade your restore environment before creating backups in a new format.
3. Set `RH_SECRET_STORAGE_SUITE` (Helm: `api.secretStorageSuite`) to the
   chosen profile on every writer, restart, unseal if needed and check
   `GET /readiness`. New writes use that profile immediately. Existing rows
   remain readable during the backfill.
4. With an admin token granting write access, send one batch at a time.
   For example, with `RH_SECRET_STORAGE_SUITE=aesgcm-xchacha20`:

   ```bash
   curl --fail-with-body -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
     "$VAULT_URL/api/v1/vault/secrets/migrate-storage?target_suite=aesgcm-xchacha20&limit=25"
   ```

   Repeat until the response contains `"has_more": false`. Each batch commits
   up to 100 rows atomically. Reads can continue. Writers may briefly wait.
   If a writer already holds the lock, retry after the HTTP 409
   `Retry-After` delay. A policy mismatch also returns 409 and requires
   correcting the configuration or target. After interruption, repeat the
   same request. The operation includes retained history and preserves
   version numbers. Each committed nonempty batch adds an audit entry.
5. Check a current and historical value and run `rhorizon audit verify`.
   A normal migration runs in place and requires no dump/import.

**Downgrade:** while all readers are still upgraded, set the historical
profile on every writer and repeat the migration with
`target_suite=xchacha20-aesgcm` until complete. Verify reads before
downgrading. Keep a compatible restore environment for backups taken while
optional profiles were in use. Restoring the pre-migration snapshot
discards writes made after that snapshot.

## Breaking changes when enabling optional algorithms

| Change | Who is affected | Before switching |
|---|---|---|
| ML-DSA-65 audit signing | Standalone and HA. Older offline verifiers cannot read new v2 proofs. | Upgrade the API, key custodians and offline verifiers. Keep the trusted Ed25519 fingerprint for old exports and distribute the new signer fingerprint through a trusted channel. [Audit signing policy](../concepts/audit.md#audit-signing-policy) |
| Hybrid HA rotation envelopes | HA only. Hybrid mode rejects classic envelopes. A peer without a signed hybrid recipient key can be quarantined at the next rotation. | Upgrade every node under the default policy, check the recipient readiness query, then enable hybrid mode everywhere before rotating keys. [Rotation envelopes](high-availability.md#rotation-envelopes) |
| ML-DSA-65 cluster certificates | HA only. Incompatible TLS clients and proxies, including clients of a shared public listener, can lose connectivity when certificates renew. | Test the TLS path in staging. Save the current public CA, coordinate explicit CA rotation with trust-store updates and verify renewal on each node during the grace period. [Cluster certificates](high-availability.md#cluster-certificates) |

Switching a setting back affects future issuance. Keep a compatible verifier
for historical v2 audit evidence and upgraded HA readers for pending hybrid
envelopes. Changing the CA setting alone does not replace an issued CA.
