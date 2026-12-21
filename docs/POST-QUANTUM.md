# Quantum-resistant posture

rhorizon's data-at-rest design uses 256-bit symmetric primitives and
information-theoretic secret sharing. Shor's algorithm does not break those
primitives; Grover's algorithm reduces the brute-force margin of symmetric
keys. Transport prefers a hybrid KEM, while interactive authentication and
certificate signatures remain classical.

Two constraints frame the assessment below:

- **Symmetric cryptography and public-key exchange have different quantum
  margins.** The configured 256-bit symmetric primitives retain an estimated
  128-bit brute-force margin under Grover's algorithm. A hybrid
  key-encapsulation mechanism combines ML-KEM with classical X25519 for TLS
  key exchange.
- **An old protocol version or a classical-only key exchange is a
  harvest-now-decrypt-later risk.** An attacker records the handshake today and
  may decrypt the session if a cryptographically relevant quantum computer
  later breaks its classical exchange. Operators must verify hybrid negotiation
  on each transport path; configured classical fallbacks are not
  quantum-resistant.

## Application primitives (data at rest, internal)

Assessment at the configured key sizes:

| Primitive | Role | Quantum status |
|---|---|---|
| Argon2id | master-key derivation from the password | password strength and KDF cost remain decisive |
| HKDF-SHA512 | sub-key derivation | symmetric construction; not broken by Shor |
| XChaCha20-Poly1305 | secret encryption (secret to DEK), 256-bit | estimated 128-bit brute-force margin under Grover |
| AES-256-GCM | double envelope (DEK to dek_key) | estimated 128-bit brute-force margin under Grover |
| HMAC-SHA512 | token auth | symmetric construction; not broken by Shor |
| HMAC chain | audit tamper-evidence | symmetric construction; no public-key signature dependency |
| Shamir GF(256) | cluster failover shares | information-theoretic if shares remain independent and the threshold is uncompromised |
| HMAC bootstrap (ha_password) | cross-node HA JOIN | symmetric construction; password entropy still matters |
| age passphrase (scrypt + ChaCha20-Poly1305) | encrypted backups | password strength and KDF cost remain decisive |

Stored ciphertext does not depend on a recorded public-key handshake: it uses
AES-256 / XChaCha20 under password-derived key material, and age backups use the
scrypt passphrase recipient rather than an X25519 recipient. Main and MCP audit rows support an explicit signing policy.

### Changing the audit row signature

Upgrade all readers, API nodes and key custodians before setting
`RH_AUDIT_SIGNATURE_ALGORITHM=ml-dsa-65` on each API instance
(Helm: `api.auditSignatureAlgorithm`). The default, `auto`, prefers Ed25519
and permits HMAC-SHA512 fallback. Explicit `ml-dsa-65` and `ed25519` fail a
signed write if the required signer is unavailable. Sealed events keep the
existing `unsigned` marker.

Rust derives the ML-DSA-65 key from the wrapped audit identity seed using a
distinct HKDF-SHA512 domain. Rows carry their algorithm and signer fingerprint.
Check both `/api/v1/vault/audit/verify` and `/api/v1/vault/audit/mcp/verify`
after changing policy. Preserve the historical public keys in
`vault_audit_signer_certs` alongside the logs in database restores. Switching
back to `auto` affects subsequent writes. Readers still need ML-DSA-65 support
for existing rows. Each new ML-DSA-65 signature takes 6,618 hex characters,
compared with 128 for Ed25519. Merkle checkpoints written as main audit rows
inherit the row policy.

## Client and perimeter primitives (current)

Concrete versions in the shipped image: OpenSSL 3.5.x, TLS 1.3, PostgreSQL 18,
Go 1.25, rustls with aws-lc-rs.

| Surface | Primitive (current) | Type | Quantum status |
|---|---|---|---|
| UI / client TLS (nginx) | TLS 1.3 `X25519MLKEM768` preferred | hybrid KEM with classical fallback | quantum-resistant only when the hybrid group is negotiated |
| PG to API (asyncpg) | TLS 1.3 `ssl_groups=X25519MLKEM768:...` (PG 18 + OpenSSL 3.5) | hybrid KEM with classical fallback | quantum-resistant only when the hybrid group is negotiated |
| Inter-node HA | mTLS with Ed25519 or ML-DSA-65 certificates | cluster identity | CA signature policy is independent of the TLS group |
| HA rotation | X25519 or X25519 + ML-KEM-768 | recipient envelope | hybrid wrap is opt-in |
| Go connectors (terraform / ESO providers) | `X25519MLKEM768` default (Go 1.25) | hybrid KEM | verify negotiation against the target |
| rh-* Rust agent (fetch/inject/watch) | `X25519MLKEM768` via aws-lc-rs rustls | hybrid KEM | verify negotiation against the target |
| WebAuthn / FIDO2 | ES256 or RS256 at registration | signature | classical (interactive, not harvestable) |

The Rust agent uses rustls with aws-lc-rs for its connection to the vault.
Run `tools/pq-verify.sh host:port` against the TLS endpoint the agent uses.
For a private CA, set `RH_VAULT_CAFILE` to its PEM file for the check.
OpenSSL requires TLS 1.3 and the hybrid group. The Rust probe uses the agent's
normal group preferences and reads the negotiated group from the authenticated
connection. Both probes must confirm `X25519MLKEM768` on that host and port.
This checks key exchange on those connections. Certificate signatures and any
TLS hop behind a reverse proxy need their own assessment.

## Symmetric vs asymmetric

| Class | Used for | Examples | Quantum status |
|---|---|---|---|
| Symmetric | data at rest, auth, KDF | AES-256-GCM, XChaCha20, HMAC-SHA512, Argon2id | 256-bit keys retain an estimated 128-bit Grover margin |
| KEM (key exchange) | TLS handshakes | `X25519MLKEM768` (ML-KEM-768 hybrid, FIPS 203) | quantum-resistant when negotiated |
| Signature | cluster certificates, WebAuthn | Ed25519 or ML-DSA-65 for the cluster, ES256 or RS256 for WebAuthn | depends on the selected policy |
| Secret sharing | HA failover | Shamir GF(256) | information-theoretic under its share assumptions |

The negotiated TLS group determines session key exchange. The certificate
authenticates the peer. Horizon configures these independently.

## PKI engine signatures (ML-DSA, optional)

The [PKI engine](PKI.md) issues service-identity certificates for relying
parties under your control.

The CA algorithm is selectable per CA: `ed25519` (classical) or `ml-dsa-65`
(ML-DSA, FIPS 204). ML-DSA certs are signed by an in-vault Rust signer
(`fips204`, pure Rust, no OpenSSL 3.5+ dependency, so it works on LibreSSL too)
and are interoperable with OpenSSL 3.5+/`cryptography` 49+. The `fips204` crate
is not yet independently audited, so it is gated by NIST ACVP ML-DSA-65
known-answer vectors and cross-verified against OpenSSL; constant-time posture
is covered in [Side-channels](SIDE-CHANNELS.md).

Selecting ML-DSA removes the classical signature from that issued certificate
chain for relying parties that support it. End-to-end transport resistance
still depends on live negotiation of `X25519MLKEM768`; configured classical
fallbacks remain. Cluster mTLS has its own CA policy. WebAuthn enrollment offers ES256 and RS256.

## Configuration and verification

`frontend/nginx-tls.conf` pins the TLS 1.3 key exchange to the hybrid group:

```
ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;
```

`X25519MLKEM768` is the IETF hybrid of classical X25519 and ML-KEM-768. Listing
it first makes PQ-capable clients negotiate it; the X25519 / P-256 fallback
keeps older clients working. PostgreSQL 18 mirrors this with
`ssl_groups=X25519MLKEM768:X25519:secp256r1` (set `PG_SSL_GROUPS` in `.env`).

Requirements, all met by the pinned image: OpenSSL 3.5 or newer (exposes
`X25519MLKEM768`; nginx rejects the group at startup on older libssl) and
TLS 1.3 (the hybrid KEM is a TLS 1.3 group; TLS 1.2 falls back to classical
ECDHE).

Check both TLS implementations against a vault using a private CA:

```bash
RH_VAULT_CAFILE=ca.pem tools/pq-verify.sh vault.example:8443
```

## Migration priorities

1. **Agent transport.** Verify every TLS termination point used by agents. The next enforcement step is an opt-in policy that rejects plaintext and classical-only handshakes before sending credentials. Test older clients and private CAs before enabling it.
2. **HA rekey envelopes.** Upgrade all nodes in X25519 mode and verify their signed hybrid keys before enabling `RH_CLUSTER_REKEY_ALGORITHM=x25519-ml-kem-768`. [Rollout and readiness query](docs/howto/high-availability.md#cluster-cryptographic-policy)
3. **Audit evidence.** The row policy also applies to new verification anchors and export manifests. Mode `ml-dsa-65` emits v2 proofs. Both `auto` and `ed25519` emit Ed25519 v1 proofs. Distribute the compatible CLI and the ML-DSA-65 fingerprint through a trusted channel before switching. With the vault unsealed, run a full verification and check that `verification_anchor.sig_alg` is `ml-dsa-65`. Keep the Ed25519 fingerprint to verify earlier exports.
4. **Cluster identities.** Set `RH_CLUSTER_CA_ALGORITHM=ml-dsa-65` after testing all TLS peers, explicitly rotate the CA on existing clusters and distribute the new root to external trust stores. Verify the renewed client and server certificates during the grace period. WebAuthn enrollment has its own policy.
