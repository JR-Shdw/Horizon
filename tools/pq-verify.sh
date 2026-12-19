#!/usr/bin/env bash
# Check the negotiated TLS group independently with OpenSSL and the Rust agent.
# Usage: RH_VAULT_CAFILE=ca.pem tools/pq-verify.sh vault.example:8443
set -euo pipefail

target=${1:-pq.cloudflareresearch.com:443}
if [[ $target =~ ^\[([[:xdigit:]:.]+)\]:([0-9]+)$ ]]; then
    host=${BASH_REMATCH[1]}
    verify=(-verify_ip "$host")
elif [[ $target =~ ^([a-zA-Z0-9._-]+):([0-9]+)$ ]]; then
    host=${BASH_REMATCH[1]}
    if [[ $host =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        verify=(-verify_ip "$host")
    else
        verify=(-servername "$host" -verify_hostname "$host")
    fi
else
    echo "Expected host:port or [IPv6]:port" >&2
    exit 1
fi

if [[ -n ${RH_VAULT_CAFILE+x} ]]; then
    verify+=(-CAfile "$RH_VAULT_CAFILE")
fi

# A successful authenticated TLS 1.3 handshake with exactly one permitted
# group proves which group was used, independently of s_client output wording.
openssl s_client -connect "$target" -verify_return_error "${verify[@]}" \
    -tls1_3 -groups X25519MLKEM768 -alpn http/1.1 -brief -no_ign_eof </dev/null
echo "[OpenSSL] negotiated TLS 1.3 X25519MLKEM768"

agent_dir="$(cd "$(dirname "$0")/../agent/rust" && pwd)"
cargo run --quiet --locked --release --manifest-path "$agent_dir/Cargo.toml" \
    --example pq_verify -- "https://$target"
echo "PQ parity confirmed for $target"
