# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 shdw <horizon@resurgamus.com>
"""Signed, per-node sealed-box rekey envelope.

S1 (key_epoch fence) made a multi-host rotation observably-safe : a peer whose
in-RAM keys lag the rotated generation quarantines itself out of ``/readiness``
instead of serving 500s. But recovery was manual (operator re-unseal). This
module is the S2 roll-forward : after a NON-emergency rotation the master
publishes a temporary, signed, per-recipient envelope so live-but-stale peers
adopt the new generation automatically -- no operator action, no plaintext key
on the wire, and nothing recoverable from the DB alone.

An ephemeral AES-256-GCM key encrypts the bundle. Each recipient gets its own
wrap of that key using the configured suite. V2 authenticates the recipient's
hybrid public key with its cluster identity and binds the wrap to the signed
blob and node UUID. Both versions use the rotating node's cluster certificate
to verify the origin of the blob before opening a wrap.

The envelope wraps the 160-byte sub-key bundle
``hmac||dek||audit||ha_wrap||pki_wrap``
(exactly :meth:`VaultState.export_subkeys_for_shamir` produces and
:meth:`VaultState.unseal` consumes), so it is rotation-type agnostic -- one path
covers ``rotate-password`` and ``rotate-dek-key`` alike, mirroring how keys
already cross hosts during Shamir failover.

This module is pure crypto + DB : :func:`publish_envelope` (master) writes rows,
:func:`consume_envelope` (peer) verifies and returns the validated bundle. The
in-RAM adoption (seal/unseal + Shamir re-split + follower RPC refresh) lives in
``cluster_ha_loops`` so this module does not import ``cluster_setup`` (no cycle).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from rhorizon_crypto import hybrid_rekey_seal, rekey_seal, secure_zero
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from . import cluster_ca, cluster_cert, cluster_membership
from .config import settings
from .crypto import hmac_token
from .vault_state import vault

log = logging.getLogger("rhorizon.cluster_rekey")

# Shared-row sentinel : the single row per epoch that carries the bulk blob +
# identity signature + signer cert. Per-recipient rows use real node_uuids, none
# of which can be "*" (UUIDs are hex+dashes), so there is no collision.
SHARED_ROW_UUID = "*"

BUNDLE_LEN = 160  # hmac(32) || dek(32) || audit(32) || ha_wrap(32) || pki_wrap(32)
_AESGCM_NONCE_LEN = 12
_V2 = b"RHRE\x02"
_V1_BLOB_LEN = _AESGCM_NONCE_LEN + BUNDLE_LEN + 16


def _recipient_aad(digest: bytes, node_uuid: str) -> bytes:
    return b"rhorizon.ha.rekey.v2.recipient\0" + digest + node_uuid.encode()


def _key_claim(cluster_id: str, node_uuid: str, public: bytes) -> bytes:
    return json.dumps(
        ["rhorizon.ha.recipient.v2", cluster_id, node_uuid, public.hex()],
        separators=(",", ":"),
    ).encode()


async def advertise_recipient(
    db: AsyncSession, node_uuid: str, legacy: bytes, hybrid: bytes
) -> bool:
    """Sign the hybrid recipient key once per keypair or certificate renewal."""
    row = (
        await db.execute(
            text("""
        SELECT cert_fingerprint FROM vault_cluster_nodes WHERE node_uuid = :u
          AND (rekey_pub IS DISTINCT FROM :p OR rekey_pub_hybrid IS DISTINCT FROM :h
               OR rekey_attestation->>'fingerprint' IS DISTINCT FROM cert_fingerprint)
    """),
            {"u": node_uuid, "p": legacy, "h": hybrid},
        )
    ).fetchone()
    if row is None:
        return False

    cluster_id = await _read_config(db, "vault_cluster_config", "cluster_id")
    proof = None
    try:
        pair = cluster_cert.load_cluster_cert(
            settings.cluster_cert_path, settings.cluster_cert_key_path
        )
        if (
            pair
            and cluster_id
            and cluster_ca.compute_fingerprint(pair[0]) == row.cert_fingerprint
        ):
            message = _key_claim(cluster_id, node_uuid, hybrid)
            signature = cluster_ca.parse_key(pair[1]).sign(message)
            public = cluster_ca.parse_cert(pair[0]).public_key()
            if not isinstance(public, cluster_ca.ClusterPublicKey):
                raise ValueError("unsupported recipient identity")
            public.verify(signature, message)
            proof = json.dumps(
                {
                    "fingerprint": row.cert_fingerprint,
                    "cert": pair[0].decode("ascii"),
                    "signature": signature.hex(),
                }
            )
    except (
        OSError,
        InvalidSignature,
        ValueError,
        TypeError,
        UnsupportedAlgorithm,
        cluster_ca.ClusterCaError,
    ):
        # Renewal updates the two credential files separately. Preserve the
        # legacy advertisement and retry the signed claim on the next heartbeat.
        log.warning("rekey recipient identity unavailable for %s", node_uuid)
    result = await db.execute(
        text("""
        UPDATE vault_cluster_nodes SET rekey_pub=:p, rekey_pub_hybrid=:h,
               rekey_attestation=CAST(:proof AS jsonb)
        WHERE node_uuid=:u AND cert_fingerprint=:fpr
          AND (rekey_pub IS DISTINCT FROM :p OR rekey_pub_hybrid IS DISTINCT FROM :h
               OR rekey_attestation IS DISTINCT FROM CAST(:proof AS jsonb))
    """),
        {
            "u": node_uuid,
            "p": legacy,
            "h": hybrid if proof else None,
            "proof": proof,
            "fpr": row.cert_fingerprint,
        },
    )
    return bool(result.rowcount)


def _aad(cluster_id: str, epoch: int) -> bytes:
    """Associated data binding the blob to one cluster + one generation.

    Binding ``cluster_id`` stops a blob from being replayed into a different
    cluster ; binding ``epoch`` stops a rollback replay of an older generation.
    """
    return f"vault-rekey:{cluster_id}:{epoch}".encode()


def _signed_digest(cluster_id: str, epoch: int, blob: bytes) -> bytes:
    """SHA-512 over (cluster_id || epoch || blob) -- the signed message.

    Same cluster_id/epoch binding as the AAD : the signature attests *this*
    blob, for *this* cluster, at *this* generation.
    """
    h = hashlib.sha512()
    h.update(f"vault-rekey:{cluster_id}:{epoch}:".encode())
    h.update(blob)
    return h.digest()


async def _read_config(db: AsyncSession, table: str, key: str) -> str | None:
    row = (
        await db.execute(
            text(f"SELECT value FROM {table} WHERE key = :k"),  # noqa: S608 (table is a literal)
            {"k": key},
        )
    ).fetchone()
    return row.value if row else None


# -- master side -----------------------------------------------------------


async def publish_envelope(
    db: AsyncSession,
    bundle: bytearray,
    epoch: int,
    rotator_is_master: bool = True,
) -> int:
    """Seal ``bundle`` to every live peer and write the epoch's envelope rows.

    Called AFTER the rotation has committed (its own follow-up txn), NON-
    emergency only. ``bundle`` is the new generation's 160-byte
    ``hmac||dek||audit||ha_wrap`` ; the caller hands ownership over and this
    function ``secure_zero``'s it before returning.

    ``rotator_is_master`` -- whether the worker running this rotation is its
    host's key-holding master. ``rotate_password`` runs in whichever uvicorn
    worker the routing mesh picked, NOT necessarily the master. When the
    rotator IS the master, ``VaultState.unseal`` already pushed the new sub-
    keys into the running RPC listener (``set_subkeys``), so this host is
    current and is excluded from the recipient set (the historical behaviour).
    When the rotator is a FOLLOWER, the host's master process (a different PID,
    sharing this node's ``node_uuid``) was NOT refreshed and still serves the
    pre-rotation generation ; it MUST receive a roll-forward envelope like any
    other stale node, so ``self`` is kept in the recipient set. Omitting it
    (the old unconditional behaviour) stranded the rotating host : no envelope
    -> ``_rekey_roll_forward_body`` finds nothing -> the fence quarantines the
    whole host until an operator re-unseals it.

    Replace the shared ciphertext and all recipient wraps in one transaction.
    A republish generates a new content key, including for the same epoch.
    Serialize publishers so a delayed retry cannot replace a newer generation
    or downgrade an existing hybrid envelope for the same generation.

    Returns the number of per-recipient rows written (0 if not an HA cluster,
    no cert on disk, or no eligible peers). Best-effort and self-contained : on
    any failure it rolls back its own txn and returns 0, because a missing
    envelope degrades cleanly to the S1 fence (peers quarantine) -- it must
    never compromise the rotation that already committed.
    """
    try:
        if len(bundle) != BUNDLE_LEN:
            log.error(
                "publish_envelope: bundle is %d bytes, expected %d",
                len(bundle),
                BUNDLE_LEN,
            )
            return 0

        cluster_id = await _read_config(db, "vault_cluster_config", "cluster_id")
        if not cluster_id:
            # Not an initialised HA cluster -- nothing to propagate to.
            return 0

        cert_pair = cluster_cert.load_cluster_cert(
            settings.cluster_cert_path, settings.cluster_cert_key_path
        )
        if cert_pair is None:
            log.warning(
                "publish_envelope: no cluster cert on disk -- skipping envelope"
            )
            return 0
        signer_cert_pem, signer_key_pem = cert_pair
        signer_key = cluster_ca.parse_key(signer_key_pem)

        # Eligible recipients : live members with a published rekey_pub, minus
        # evicted and revoked nodes. ``self`` (this node_uuid) is excluded ONLY
        # when the rotator is the master -- then the host's RPC listener was
        # already refreshed in-place and is current. When a follower rotated,
        # the host's master is stale and shares this node_uuid, so we KEEP self
        # in the set or it would be stranded (no envelope -> fence quarantine).
        # Omitting a node EXCLUDES it -- it falls back to the fence.
        from .node_uuid import get_node_uuid

        self_uuid = get_node_uuid()
        keep_self = not rotator_is_master  # follower rotation : host master is stale
        hybrid = settings.cluster_rekey_algorithm == "x25519-ml-kem-768"
        await db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext('rhorizon:ha:rekey-publish'))")
        )
        latest = (
            await db.execute(
                text(
                    "SELECT key_epoch, octet_length(blob) AS size, "
                    "substring(blob from 1 for 5) AS prefix FROM vault_rekey_envelope "
                    "WHERE node_uuid = :u AND key_epoch >= :e "
                    "ORDER BY key_epoch DESC LIMIT 1"
                ),
                {"u": SHARED_ROW_UUID, "e": epoch},
            )
        ).fetchone()
        if latest and (
            latest.key_epoch > epoch
            or (
                not hybrid
                and latest.size == len(_V2) + _V1_BLOB_LEN
                and latest.prefix == _V2
            )
        ):
            await db.commit()
            return 0
        revoked = await cluster_membership.read_revoked_uuids(db)
        key_column = "rekey_pub_hybrid" if hybrid else "rekey_pub"
        rows = (
            await db.execute(
                text(
                    f"SELECT node_uuid, {key_column} AS rekey_pub, cert_fingerprint, "
                    "rekey_attestation FROM vault_cluster_nodes "
                    f"WHERE {key_column} IS NOT NULL AND ha_state != 'evicted'"
                )
            )
        ).fetchall()
        recipients = [
            r
            for r in rows
            if r.node_uuid not in revoked and (keep_self or r.node_uuid != self_uuid)
        ]

        # 1. Supersede older generations.
        await db.execute(
            text("DELETE FROM vault_rekey_envelope WHERE key_epoch <= :e"),
            {"e": epoch},
        )

        if not recipients and not hybrid:
            # Hybrid publishes its signed version marker even without recipients,
            # so a delayed classic writer cannot downgrade this generation.
            await db.commit()
            return 0

        # 2. Ephemeral content key + bulk wrap + origin signature.
        k = bytearray(os.urandom(32))
        try:
            nonce = os.urandom(_AESGCM_NONCE_LEN)
            ct = AESGCM(bytes(k)).encrypt(nonce, bytes(bundle), _aad(cluster_id, epoch))
            blob = (_V2 if hybrid else b"") + nonce + ct
            digest = _signed_digest(cluster_id, epoch, blob)
            sig = signer_key.sign(digest)

            # 3. Shared row (upsert so a re-published epoch is idempotent).
            await db.execute(
                text(
                    "INSERT INTO vault_rekey_envelope "
                    "(key_epoch, node_uuid, blob, sig, signer_cert) "
                    "VALUES (:e, :u, :blob, :sig, :cert) "
                    "ON CONFLICT (key_epoch, node_uuid) DO UPDATE SET "
                    "blob = EXCLUDED.blob, sig = EXCLUDED.sig, "
                    "signer_cert = EXCLUDED.signer_cert, created_at = NOW()"
                ),
                {
                    "e": epoch,
                    "u": SHARED_ROW_UUID,
                    "blob": blob,
                    "sig": sig,
                    "cert": signer_cert_pem.decode("ascii"),
                },
            )

            # 4. Per-recipient sealed boxes.
            written = 0
            if hybrid and recipients:
                ca = await cluster_ca.load_cluster_ca_cert(db)
                if ca is None:
                    raise ValueError("missing cluster CA for hybrid rekey")
                prev_ca = await cluster_ca.load_cluster_ca_prev_cert(db)
            for recipient in recipients:
                uuid, pub = recipient.node_uuid, bytes(recipient.rekey_pub)
                try:
                    if hybrid:
                        proof = recipient.rekey_attestation
                        cert = proof["cert"]
                        if (
                            cluster_ca.compute_fingerprint(cert.encode("ascii"))
                            != recipient.cert_fingerprint
                        ):
                            raise ValueError("recipient certificate changed")
                        signer = _verify_signer_cert(
                            cert, ca, prev_ca, expected_node=uuid
                        )
                        signer.verify(
                            bytes.fromhex(proof["signature"]),
                            _key_claim(cluster_id, uuid, pub),
                        )
                        wrapped = hybrid_rekey_seal(
                            pub, k, _recipient_aad(digest, uuid)
                        )
                    else:
                        wrapped = rekey_seal(pub, k)
                except Exception:
                    log.warning(
                        "publish_envelope: bad rekey_pub for %s -- skipping", uuid
                    )
                    continue
                await db.execute(
                    text(
                        "INSERT INTO vault_rekey_envelope "
                        "(key_epoch, node_uuid, wrapped_k, recipient_fpr) "
                        "VALUES (:e, :u, :w, :fpr) "
                        "ON CONFLICT (key_epoch, node_uuid) DO UPDATE SET "
                        "wrapped_k = EXCLUDED.wrapped_k, "
                        "recipient_fpr = EXCLUDED.recipient_fpr, "
                        "created_at = NOW()"
                    ),
                    {
                        "e": epoch,
                        "u": uuid,
                        "w": wrapped,
                        "fpr": hashlib.sha256(pub).digest(),
                    },
                )
                written += 1
        finally:
            secure_zero(k)

        await db.commit()
        log.info(
            "publish_envelope: epoch=%d sealed to %d/%d recipients",
            epoch,
            written,
            len(recipients),
        )
        return written
    except Exception:
        log.warning(
            "publish_envelope failed -- peers fall back to fence", exc_info=True
        )
        try:
            await db.rollback()
        except Exception:
            pass
        return 0
    finally:
        secure_zero(bundle)


# -- peer side -------------------------------------------------------------


def _verify_signer_cert(
    cert_pem: str,
    ca_cert_pem: bytes,
    prev_ca_cert_pem: bytes | None,
    *,
    expected_node: str | None = None,
) -> cluster_ca.ClusterPublicKey:
    """Validate the signer cert against the cluster CA ; return its public key.

    Reuses the mTLS dual-CA verifier (current CA first, prev CA during a
    rotation grace window) so envelope origin-auth survives a CA rotation
    exactly like client-cert auth does. Also enforces the cert validity window.
    Raises on any failure -- the caller treats a raise as "reject, do not adopt"
    (the fence then quarantines).
    """
    from . import cluster_mtls

    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError("signer cert outside validity window")
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    prev_ca = (
        x509.load_pem_x509_certificate(prev_ca_cert_pem) if prev_ca_cert_pem else None
    )
    # Raises MtlsBadSignatureError if neither CA signed the cert.
    cluster_mtls._verify_signature_dual(cert, ca_cert, prev_ca)
    cluster_mtls._verify_client_cert_usage(cert)
    if expected_node is not None and cluster_mtls._extract_cn(cert) != expected_node:
        raise ValueError("recipient certificate belongs to another node")
    public = cert.public_key()
    if not isinstance(public, cluster_ca.ClusterPublicKey):
        raise ValueError("unsupported envelope signer key")
    return public


async def consume_envelope(
    db: AsyncSession, my_uuid: str, *, epoch: int | None = None
) -> bytearray | None:
    """Open + verify this node's envelope for the current DB epoch.

    Peer-side. Returns the validated 160-byte sub-key bundle (a bytearray the
    caller MUST adopt then ``secure_zero``), or ``None`` when there is nothing
    to do or the envelope must be rejected -- in which case the S1 fence
    quarantines the node. Does NOT mutate vault state : verification is fully
    separated from adoption (the caller, ``cluster_ha_loops``, performs the
    seal/unseal + Shamir re-split + row teardown only on a non-None return).

    Rejection (returns None, fence handles) on : no envelope row for this node
    at the current epoch (excluded / emergency / sealed-at-rotation), missing
    shared row, sealed box that does not open, signer cert not CA-signed,
    invalid signature, or a master_check self-consistency mismatch.
    """
    from .key_epoch import get_key_epoch

    db_epoch = await get_key_epoch(db) if epoch is None else epoch
    local = vault.key_epoch
    if local is None or local >= db_epoch:
        return None  # unknown generation, or already current -- nothing to roll

    shared = (
        await db.execute(
            text(
                "SELECT blob, sig, signer_cert FROM vault_rekey_envelope "
                "WHERE key_epoch = :e AND node_uuid = :u"
            ),
            {"e": db_epoch, "u": SHARED_ROW_UUID},
        )
    ).fetchone()
    mine = (
        await db.execute(
            text(
                "SELECT wrapped_k FROM vault_rekey_envelope "
                "WHERE key_epoch = :e AND node_uuid = :u"
            ),
            {"e": db_epoch, "u": my_uuid},
        )
    ).fetchone()
    # Fail closed on a partial shared row (e.g. blob set, sig NULL): guard every
    # field consumed below so bytes(shared.sig) can't raise out (DB-write attacker).
    if (
        shared is None
        or mine is None
        or shared.blob is None
        or shared.sig is None
        or shared.signer_cert is None
        or mine.wrapped_k is None
    ):
        log.warning(
            "consume_envelope: no/partial envelope for node=%s epoch=%d -- fencing",
            my_uuid,
            db_epoch,
        )
        return None

    cluster_id = await _read_config(db, "vault_cluster_config", "cluster_id")
    ca_cert_pem = await _read_config(db, "vault_cluster_config", "cluster_ca_cert")
    if not cluster_id or not ca_cert_pem:
        log.error("consume_envelope: cluster_id / CA cert missing -- cannot verify")
        return None
    prev_ca_cert_pem = await cluster_ca.load_cluster_ca_prev_cert(db)

    blob = bytes(shared.blob)
    sig = bytes(shared.sig)

    # 1. Origin authentication FIRST (I2) -- verify the signature against the CA
    #    before trusting anything. A DB-write attacker without the master key
    #    cannot forge this.
    try:
        signer_pub = _verify_signer_cert(
            shared.signer_cert, ca_cert_pem.encode("ascii"), prev_ca_cert_pem
        )
        digest = _signed_digest(cluster_id, db_epoch, blob)
        signer_pub.verify(sig, digest)
    except Exception as exc:
        log.error(
            "consume_envelope: ORIGIN AUTH FAILED for epoch=%d (%s) -- REJECTING",
            db_epoch,
            type(exc).__name__,
        )
        return None

    # 2. Possession factor (I2) -- open the sealed K with our RAM-only privkey.
    k = None
    bundle = None
    try:
        if len(blob) == len(_V2) + _V1_BLOB_LEN and blob.startswith(_V2):
            k = vault.hybrid_rekey_open(
                bytes(mine.wrapped_k), _recipient_aad(digest, my_uuid)
            )
            blob = blob[len(_V2) :]
        elif len(blob) == _V1_BLOB_LEN and settings.cluster_rekey_algorithm == "x25519":
            k = vault.rekey_seal_open(bytes(mine.wrapped_k))
        else:
            raise ValueError("unsupported HA envelope version or policy")
        # 3. Recover the bundle under K (AAD re-binds cluster_id + epoch).
        plaintext = AESGCM(bytes(k)).decrypt(
            blob[:_AESGCM_NONCE_LEN],
            blob[_AESGCM_NONCE_LEN:],
            _aad(cluster_id, db_epoch),
        )
        bundle = bytearray(plaintext)
        if len(bundle) != BUNDLE_LEN:
            raise ValueError(f"bundle is {len(bundle)} bytes, expected {BUNDLE_LEN}")

        # 4. Belt-and-braces self-consistency : the recovered hmac_key must
        #    reproduce the DB master_check. Catches a mismatched generation even
        #    if everything above somehow verified.
        master_check = await _read_config(db, "vault_config", "master_check")
        if master_check is not None:
            if hmac_token(bytes(bundle[:32]), "master-check-value") != master_check:
                raise ValueError("master_check mismatch -- recovered keys are wrong")
    except Exception as exc:
        log.error(
            "consume_envelope: key recovery failed for epoch=%d (%s) -- REJECTING",
            db_epoch,
            type(exc).__name__,
        )
        if bundle is not None:
            secure_zero(bundle)
        return None
    finally:
        if k is not None:
            secure_zero(k)

    log.warning(
        "consume_envelope: node=%s rolling forward %d -> %d (envelope verified)",
        my_uuid,
        local,
        db_epoch,
    )
    return bundle


async def delete_consumed_row(db: AsyncSession, my_uuid: str, epoch: int) -> None:
    """Per-row teardown : DELETE this node's consumed envelope row.

    Called by the adopter in the SAME committed txn as the in-RAM epoch flip
    (invariant : a node never needs its row twice). The shared row + any
    straggler per-node rows are reaped at TTL or superseded by the next
    rotation -- a converged cluster leaves the table EMPTY.
    """
    await db.execute(
        text(
            "DELETE FROM vault_rekey_envelope WHERE key_epoch = :e AND node_uuid = :u"
        ),
        {"e": epoch, "u": my_uuid},
    )
