"""Exercise both PQ probes against authenticated, loopback-only TLS servers."""

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("group", ["X25519MLKEM768", "X25519", "X25519/X25519MLKEM768"])
def test_verify_negotiated_group(tmp_path, group):
    if not shutil.which("openssl") or not shutil.which("cargo"):
        pytest.skip("requires OpenSSL with hybrid TLS and Cargo")
    groups = subprocess.run(
        ["openssl", "list", "-tls-groups"], capture_output=True, text=True
    )
    if "X25519MLKEM768" not in groups.stdout:
        pytest.skip("OpenSSL lacks X25519MLKEM768")

    # Trust a temporary self-signed end-entity certificate for this IP only.
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
    )
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    endpoint = f"127.0.0.1:{port}"
    server = subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-accept",
            endpoint,
            "-cert",
            cert,
            "-key",
            key,
            "-tls1_3",
            "-serverpref",
            "-groups",
            group,
            "-www",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            assert server.poll() is None, "OpenSSL server exited during startup"
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("OpenSSL server did not start")

        env = {**os.environ, "RH_VAULT_CAFILE": str(cert)}
        result = subprocess.run(
            [ROOT / "tools/pq-verify.sh", endpoint],
            env=env,
            capture_output=True,
            text=True,
        )
        if group == "X25519MLKEM768":
            assert result.returncode == 0, result.stderr
            assert "[rust/aws-lc-rs] negotiated TLS 1.3 X25519MLKEM768" in result.stdout
            untrusted_env = env.copy()
            del untrusted_env["RH_VAULT_CAFILE"]
            untrusted = subprocess.run(
                [ROOT / "tools/pq-verify.sh", endpoint],
                env=untrusted_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert untrusted.returncode != 0
            assert "PQ parity confirmed" not in untrusted.stdout
        elif group == "X25519/X25519MLKEM768":
            assert "[OpenSSL] negotiated TLS 1.3 X25519MLKEM768" in result.stdout
            assert result.returncode != 0
            assert "Some(X25519)" in result.stderr, result.stderr
        else:
            assert result.returncode != 0
            # OpenSSL rejects the classical server first. Test the Rust probe
            # independently too: it offers the hybrid group on this connection.
            rust = subprocess.run(
                [
                    "cargo",
                    "run",
                    "--release",
                    "--quiet",
                    "--locked",
                    "--example",
                    "pq_verify",
                    "--",
                    f"https://{endpoint}",
                ],
                cwd=ROOT / "agent/rust",
                env=env,
                capture_output=True,
                text=True,
            )
            assert rust.returncode != 0
            assert "Some(X25519)" in rust.stderr, rust.stderr
    finally:
        server.terminate()
        server.wait(timeout=5)
