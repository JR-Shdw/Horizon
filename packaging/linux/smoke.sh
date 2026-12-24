#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run only inside the disposable container created by tools/test-linux-packages.
set -euo pipefail
components=(client mcp agent server)
if [[ $1 == debian ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    for component in "${components[@]}"; do
        pkg=(/packages/rhorizon-"$component"_*.deb)
        [[ $(dpkg-deb -f "${pkg[@]}" Package) == "rhorizon-$component" ]]
        apt-get install -y --no-install-recommends "${pkg[@]}"
    done
    apt-get install -y --no-install-recommends systemd nginx curl openssl
else
    pacman -Syu --noconfirm
    for component in "${components[@]}"; do
        pkg=(/packages/rhorizon-"$component"-*.pkg.tar.zst)
        [[ $(pacman -Qp "${pkg[@]}" | cut -d' ' -f1) == "rhorizon-$component" ]]
        pacman -U --noconfirm "${pkg[@]}"
    done
    pacman -S --needed --noconfirm systemd nginx curl openssl
fi
rhorizon version
rhorizon-mcp-server --version
rhorizon-mcp-hub --version
systemd-analyze verify /usr/lib/systemd/system/rhorizon-server.service
[[ $(stat -c '%a:%u' /etc/rhorizon/server.env) == 600:0 ]]
test -x /usr/lib/rhorizon-server/bin/rhorizon-custodian
for command in rh-fetch rh-inject rh-watch rh-podman rh-mcp-gateway; do command -v "$command"; done
useradd -r rhorizon
install -d -o rhorizon -g rhorizon -m 700 /run/rhorizon /var/lib/rhorizon /var/log/rhorizon
cd /usr/lib/rhorizon-server
# Start the same program and environment as the unit, under a dedicated uid.
mapfile -t service_env < <(sed -n 's/^Environment=//p' /usr/lib/systemd/system/rhorizon-server.service)
set -a
. /etc/rhorizon/server.env
set +a
runuser -u rhorizon -- env "${service_env[@]}" RH_DATABASE_SSL=disable \
    RH_DATABASE_URL=postgresql+asyncpg://postgres@127.0.0.1:5432/rhorizon \
    ./run-api.sh >/tmp/api.log 2>&1 &
launcher=$!
trap 'kill "$launcher" 2>/dev/null || true' EXIT
for i in {1..90}; do
    curl -fsS http://127.0.0.1:8201/health >/dev/null 2>&1 && break
    kill -0 "$launcher" || { cat /tmp/api.log >&2; exit 1; }
    sleep 1
done
curl -fsS http://127.0.0.1:8201/health >/dev/null || { tail -60 /tmp/api.log >&2; exit 1; }
install -d -m 700 /etc/rhorizon/certs
cd /etc/rhorizon/certs
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem 2>/dev/null
cat >/tmp/nginx.conf <<'NGINX'
events {}
http {
    include /etc/nginx/mime.types;
    access_log off;
    include /usr/share/rhorizon-server/nginx.conf.example;
}
NGINX
nginx -t -c /tmp/nginx.conf
nginx -c /tmp/nginx.conf
export RH_ADDR=https://localhost:8200 RH_VAULT_URL=https://localhost:8200
export RH_VAULT_CAFILE=/etc/rhorizon/certs/cert.pem
curl --cacert "$RH_VAULT_CAFILE" -fsS "$RH_ADDR/" >/dev/null
password=$(openssl rand -hex 32)
RH_TOKEN=$(curl --cacert "$RH_VAULT_CAFILE" -fsS "$RH_ADDR/api/v1/vault/unseal" \
    -H 'Content-Type: application/json' --data "{\"password\":\"$password\"}" | \
    python3 -c 'import json,sys; print(json.load(sys.stdin)["root_token"])')
export RH_TOKEN
rhorizon set pkg-check example-value
[[ $(rhorizon get pkg-check) == example-value ]]
# rh-fetch trusts public CAs. Use the private loopback backend for this probe.
RH_ADDR=http://127.0.0.1:8201 RH_SECRETS=default/pkg-check:/tmp/fetched rh-fetch
[[ $(cat /tmp/fetched) == example-value ]]
export RH_MCP_POLICY=/tmp/policy.toml
cat >"$RH_MCP_POLICY" <<'POLICY'
[secrets]
whitelist = ["default/pkg-check"]
[tools]
allow = ["vault_get_secret"]
POLICY
chmod 600 "$RH_MCP_POLICY"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_get_secret","arguments":{"name":"pkg-check","namespace":"default"}}}' | \
    rhorizon-mcp-server | python3 -c 'import sys,json; r=json.load(sys.stdin)["result"]; assert json.loads(r["content"][0]["text"])["value"] == "example-value"'
echo "PASS $1: four installed packages, HTTPS frontend, vault, CLI, agent and MCP"
