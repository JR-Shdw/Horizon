# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 shdw <horizon@resurgamus.com>
"""Functional checks for both cluster TLS identities and the hybrid recipient wrap."""

import ssl

import pytest
from api.app import cluster_ca
from api.app.config import settings
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from rhorizon_crypto import WrapKey, hybrid_rekey_seal


@pytest.mark.parametrize(
    "algorithm, key_type",
    [
        ("ed25519", Ed25519PublicKey),
        ("ml-dsa-65", MLDSA65PublicKey),
    ],
)
def test_cluster_mutual_tls(algorithm, key_type, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cluster_ca_algorithm", algorithm)
    ca, key, _ = cluster_ca.mint_cluster_ca()
    server = cluster_ca.sign_server_cert(
        ca, key, san_ips=["127.0.0.1"], san_dns=["localhost"]
    )
    client = cluster_ca.sign_node_cert(ca, key, "client", "127.0.0.1")
    assert isinstance(cluster_ca.parse_cert(ca).public_key(), key_type)
    peers = []
    for is_client, (pem, private) in enumerate((server, client)):
        cert = cluster_ca.parse_cert(pem)
        assert isinstance(cert.public_key(), key_type)
        cert_path = tmp_path / f"cert-{is_client}.pem"
        key_path = tmp_path / f"key-{is_client}.pem"
        cert_path.write_bytes(pem)
        key_path.write_bytes(private)
        ctx = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT if is_client else ssl.PROTOCOL_TLS_SERVER
        )
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        # Native installations can use a TLS library older than the API's
        # cryptography wheel. Only the optional ML-DSA handshake needs it.
        if algorithm == "ml-dsa-65" and ssl.OPENSSL_VERSION_INFO < (3, 5):
            pytest.skip(
                f"ML-DSA unavailable in the local TLS library: {ssl.OPENSSL_VERSION}"
            )
        ctx.load_verify_locations(cadata=ca.decode("ascii"))
        ctx.load_cert_chain(cert_path, key_path)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        peer = ctx.wrap_bio(
            incoming,
            outgoing,
            server_side=not is_client,
            server_hostname="localhost" if is_client else None,
        )
        peers.append((peer, incoming, outgoing))
    complete = set()
    for _ in range(12):
        for i, (peer, _, outgoing) in enumerate(peers):
            if i not in complete:
                try:
                    peer.do_handshake()
                    complete.add(i)
                except ssl.SSLWantReadError:
                    pass
            if outgoing.pending:
                peers[1 - i][1].write(outgoing.read())
        if len(complete) == 2:
            break
    assert len(complete) == 2
    for (peer, _, _), (expected, _) in zip(peers, (client, server), strict=True):
        assert peer.version() == "TLSv1.3"
        assert peer.getpeercert(binary_form=True) == cluster_ca.parse_cert(
            expected
        ).public_bytes(serialization.Encoding.DER)


def test_hybrid_wrap_binds_recipient_and_aad():
    wrap = WrapKey()
    public, seed = wrap.generate_hybrid_rekey_keypair()
    _, other_seed = wrap.generate_hybrid_rekey_keypair()
    key = bytearray(range(32))
    aad = b"recipient-and-generation"
    sealed = hybrid_rekey_seal(public, key, aad)
    assert wrap.hybrid_rekey_open(seed, sealed, aad) == key
    for private, ciphertext, context in [
        (other_seed, sealed, aad),
        (seed, sealed, b"other"),
        (seed, sealed[:-1], aad),
        (seed, sealed[:-1] + bytes([sealed[-1] ^ 1]), aad),
        (seed, b"other" + sealed[5:], aad),
    ]:
        with pytest.raises(ValueError):
            wrap.hybrid_rekey_open(private, ciphertext, context)
