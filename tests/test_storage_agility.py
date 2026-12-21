# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 shdw <horizon@resurgamus.com>
"""KV storage profiles, restartable backfill and backup interoperability."""

import pytest
from api.app.config import settings
from api.app.database import async_session
from api.app.vault_state import vault
from rhorizon_crypto import DekCipher, WrapKey
from sqlalchemy import text

BASE = "/api/v1/vault"
KV = BASE + "/secrets"


@pytest.mark.parametrize(
    "version, sizes", [(1, (24, 12)), (2, (16, 28)), (3, (16, 12)), (4, (24, 28))]
)
def test_storage_envelopes_authenticate_both_layers(version, sizes):
    wrap = WrapKey()
    parent = bytes(range(32))
    key = wrap.encrypt(parent)
    fields = wrap.chained_secret_encrypt(key, b"value", b"dek", b"secret", version)
    encrypted, dek_nonce, ciphertext, nonce = fields
    wire = dek_nonce + encrypted + nonce + ciphertext
    assert vault._parse_chained_secret_wire(wire.hex(), version) == fields
    assert (len(nonce), len(dek_nonce)) == sizes
    assert (
        wrap.chained_secret_decrypt(
            key, encrypted, dek_nonce, b"dek", ciphertext, nonce, b"secret"
        )
        == b"value"
    )
    new_parent = bytes(reversed(parent))
    rotated = DekCipher(parent).rewrap_storage_dek_to(
        DekCipher(new_parent), dek_nonce + encrypted, b"dek"
    )
    assert (
        wrap.chained_secret_decrypt(
            wrap.encrypt(new_parent),
            rotated[-48:],
            rotated[:-48],
            b"dek",
            ciphertext,
            nonce,
            b"secret",
        )
        == b"value"
    )
    for old_aad, value_aad, tag, body in [
        (b"other", b"secret", dek_nonce, ciphertext),
        (b"dek", b"other", dek_nonce, ciphertext),
        (b"dek", b"secret", bytes([dek_nonce[0] ^ 1]) + dek_nonce[1:], ciphertext),
        (b"dek", b"secret", dek_nonce, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])),
    ]:
        with pytest.raises(ValueError):
            wrap.chained_secret_decrypt(
                key, encrypted, tag, old_aad, body, nonce, value_aad
            )


@pytest.mark.asyncio
async def test_batch_resume_and_mixed_read(client, admin_token, monkeypatch):
    headers = {"Authorization": f"Bearer {admin_token}"}
    name = "storage-switch"
    r = await client.post(
        KV + "/", json={"name": name, "value": "historical"}, headers=headers
    )
    assert r.status_code == 201
    r = await client.put(KV + "/" + name, json={"value": "current"}, headers=headers)
    assert r.status_code == 200
    suite = "aesgcm-xchacha20"
    params = {"target_suite": suite, "limit": 1}
    url = KV + "/migrate-storage"
    assert (await client.post(url, params=params, headers=headers)).status_code == 409
    monkeypatch.setattr(settings, "secret_storage_suite", suite)
    r = await client.post(
        KV + "/", json={"name": name + "-new", "value": "new profile"}, headers=headers
    )
    assert r.status_code == 201

    async def verify_values():
        for path, value in [
            (name, "current"),
            (name + "/versions/1", "historical"),
            (name + "-new", "new profile"),
        ]:
            r = await client.get(KV + "/" + path, headers=headers)
            assert r.status_code == 200
            assert r.json()["value"] == value

    await verify_values()
    async with async_session() as writer:
        await writer.execute(text("LOCK TABLE vault_secrets IN ROW EXCLUSIVE MODE"))
        busy = await client.post(url, params=params, headers=headers)
        assert busy.status_code == 409 and busy.headers["Retry-After"] == "1"
        await writer.rollback()

    real_reencrypt = vault.secret_reencrypt
    calls = 0

    async def interrupt_second_row(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ValueError("interrupted storage batch")
        return await real_reencrypt(*args)

    with monkeypatch.context() as patch:
        patch.setattr(vault, "secret_reencrypt", interrupt_second_row)
        with pytest.raises(ValueError, match="interrupted storage batch"):
            await client.post(url, params={**params, "limit": 2}, headers=headers)
    async with async_session() as db:
        count = await db.scalar(
            text(
                "SELECT count(*) FROM vault_secrets WHERE name=:n AND length(nonce)=24"
            ),
            {"n": name},
        )
        assert count == 1
    first = await client.post(url, params=params, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["has_more"] and first.json()["migrated"] == 1
    await verify_values()
    while True:
        r = await client.post(url, params={**params, "limit": 100}, headers=headers)
        assert r.status_code == 200, r.text
        if not r.json()["has_more"]:
            break
    assert (await client.post(url, params=params, headers=headers)).json()[
        "migrated"
    ] == 0
    await verify_values()
    async with async_session() as db:
        head = (
            await db.execute(
                text("SELECT version, nonce FROM vault_secrets WHERE name=:n"),
                {"n": name},
            )
        ).one()
        assert head.version == 2 and head.nonce.startswith(b"RHS2")
        history = (
            await db.execute(
                text("""
            SELECT v.version, v.nonce, d.nonce AS wrap FROM vault_secret_versions v
            JOIN vault_secrets s ON s.id=v.secret_id JOIN vault_dek d ON d.id=v.dek_id
            WHERE s.name=:n ORDER BY v.version
        """),
                {"n": name},
            )
        ).all()
        assert [row.version for row in history] == [1, 2]
        assert all(
            row.nonce.startswith(b"RHS2") and row.wrap.startswith(b"RHD2")
            for row in history
        )
    legacy = "xchacha20-aesgcm"
    monkeypatch.setattr(settings, "secret_storage_suite", legacy)
    while True:
        reverted = await client.post(
            url, params={"target_suite": legacy, "limit": 100}, headers=headers
        )
        assert reverted.status_code == 200, reverted.text
        if not reverted.json()["has_more"]:
            break
    async with async_session() as db:
        remaining = await db.scalar(
            text("""
            SELECT count(*) FROM (
                SELECT nonce, dek_id FROM vault_secrets
                UNION ALL SELECT nonce, dek_id FROM vault_secret_versions
            ) kv JOIN vault_dek d ON kv.dek_id = d.id
            WHERE length(kv.nonce) <> 24 OR length(d.nonce) <> 12
        """)
        )
        assert remaining == 0
    await verify_values()
    result = await client.get(BASE + "/audit/verify", headers=headers)
    assert result.status_code == 200
    assert result.json()["chain_intact"]


@pytest.mark.asyncio
async def test_v2_age_backup_restores_under_new_policy(
    client, admin_token, master_password, monkeypatch
):
    headers = {"Authorization": f"Bearer {admin_token}"}
    monkeypatch.setattr(settings, "secret_storage_suite", "aesgcm-xchacha20")
    r = await client.post(
        KV + "/",
        headers=headers,
        json={"name": "versioned-age", "value": "backup value"},
    )
    assert r.status_code == 201
    body = {"passphrase": "test only storage backup"}
    backup = await client.post(BASE + "/backup/create", headers=headers, json=body)
    assert backup.status_code == 200
    monkeypatch.setattr(settings, "secret_storage_suite", "aesgcm-aesgcm")
    result = await client.post(
        BASE + "/backup/restore",
        headers=headers,
        json={
            **body,
            "master_password_backup": master_password,
            "confirm_phrase": "RESTORE",
            "payload": backup.json()["payload"],
        },
    )
    assert result.status_code == 200, result.text
    assert vault.sealed
    unseal = await client.post(BASE + "/unseal", json={"password": master_password})
    headers = {"Authorization": "Bearer " + unseal.json()["root_token"]}
    r = await client.get(KV + "/versioned-age", headers=headers)
    assert r.status_code == 200 and r.json()["value"] == "backup value"
