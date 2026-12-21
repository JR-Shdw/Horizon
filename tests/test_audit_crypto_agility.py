"""Audit policy transitions use the stored signer for every historical row."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from api.app.audit import log_action, log_mcp_action
from api.app.audit_identity import ensure_audit_identity
from api.app.audit_payload import audit_mldsa_message, audit_row_payload
from api.app.config import settings
from api.app.database import async_session
from api.app.routes.audit import _load_signer_pubs, _row_payload_mcp, _row_verified
from api.app.vault_state import vault
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from sqlalchemy import text


@pytest.mark.asyncio
async def test_mixed_algorithm_chains(
    client, master_password, admin_token, monkeypatch
):
    headers = {"Authorization": f"Bearer {admin_token}"}
    response = await client.post(
        "/api/v1/vault/unseal", json={"password": master_password}
    )
    assert response.status_code == 200
    async with async_session() as db:
        await ensure_audit_identity(db)
        # Each prefix and each verifier runs over a complete, isolated chain.
        await db.execute(text("DELETE FROM vault_audit_mcp"))
        with monkeypatch.context() as legacy:
            legacy.setattr(
                "api.app.audit.resolve_signer_fpr", AsyncMock(return_value=None)
            )
            await log_action(db, actor="legacy", action="sign")
            await log_mcp_action(
                db,
                actor="legacy",
                agent_token_id=None,
                tool="read",
                backend="local",
                decision="allowed",
            )
        for policy in ("ed25519", "ml-dsa-65", "ed25519"):
            monkeypatch.setattr(settings, "audit_signature_algorithm", policy)
            await log_action(db, actor="agility", action="sign")
            await log_mcp_action(
                db,
                actor="agility",
                agent_token_id=None,
                tool="read",
                backend="local",
                decision="allowed",
                detail={"label": "clé|α"},
            )
        await db.commit()
        pubs = await _load_signer_pubs(db)
        for table, journal in (("vault_audit", "main"), ("vault_audit_mcp", "mcp")):
            rows = (
                await db.execute(
                    text(
                        f"SELECT * FROM {table} WHERE actor='agility' "
                        "ORDER BY timestamp, id"
                    )
                )
            ).fetchall()
            assert [r.sig_alg for r in rows] == ["ed25519", "ml-dsa-65", "ed25519"]
            previous, row, following = rows

            async def verify(r, prev, keys=pubs):
                return await _row_verified(
                    r,
                    prev,
                    sealed=True,
                    current_epoch=0,
                    keyring={},
                    signer_pubs=keys,
                    journal=journal,
                )

            payload = (
                audit_row_payload(row) if journal == "main" else _row_payload_mcp(row)
            )
            message = audit_mldsa_message(journal, previous.signature, payload)
            MLDSA65PublicKey.from_public_bytes(pubs[row.signer_fpr]).verify(
                bytes.fromhex(row.signature), message.encode()
            )
            assert await verify(row, previous.signature)
            assert await verify(following, row.signature)
            assert not await verify(row, "wrong predecessor")
            assert not await verify(row, previous.signature, {})
            for changes in (
                {"ip_address": "192.0.2.3"},
                {"signature": "invalid"},
                {"sig_alg": "unknown"},
            ):
                changed = SimpleNamespace(**(dict(row._mapping) | changes))
                assert await verify(changed, previous.signature) is False

    for suffix in ("verify", "mcp/verify"):
        response = await client.get(f"/api/v1/vault/audit/{suffix}", headers=headers)
        assert response.status_code == 200
        assert response.json()["chain_intact"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("policy", ["ed25519", "ml-dsa-65"])
async def test_required_algorithm_failure_aborts_write(
    client, master_password, monkeypatch, policy
):
    await client.post("/api/v1/vault/unseal", json={"password": master_password})
    monkeypatch.setattr(settings, "audit_signature_algorithm", policy)
    failing = AsyncMock(side_effect=RuntimeError("signer unavailable"))
    monkeypatch.setattr(
        vault,
        "audit_mldsa65" if policy == "ml-dsa-65" else "audit_sign_identity",
        failing,
    )
    hmac_sign = AsyncMock()
    monkeypatch.setattr(vault, "audit_sign", hmac_sign)
    async with async_session() as db:
        with pytest.raises(RuntimeError, match="signer unavailable"):
            await log_action(db, actor="strict-signing", action="write")
        count = (
            await db.execute(
                text("SELECT count(*) FROM vault_audit WHERE actor='strict-signing'")
            )
        ).scalar_one()
        assert count == 0
    hmac_sign.assert_not_awaited()
