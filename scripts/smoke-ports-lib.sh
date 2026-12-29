# shellcheck shell=bash
# smoke-ports-lib.sh — sourced by prod-smoke.sh and restore-drill.sh.
#
# docker-compose.prod.yml publishes Caddy on 80/443 of EVERY host address.
# That is right for production, but on some GitHub-hosted runners the runner's
# own egress proxy (/opt/hca/outbound-proxy) already listens on 127.0.0.2:443,
# and Docker then refuses the all-addresses bind with "failed to bind host port
# 0.0.0.0:443/tcp: address already in use". The proxy belongs to the runner, so
# leave it alone and bind only the two addresses the smoke stack uses:
#   127.0.0.1       curl on the host (--resolve HOST:443:127.0.0.1)
#   SMOKE_GATEWAY   the default bridge's gateway, through which the frontend
#                   container reaches Caddy's published :443

# smoke_write_ports_override FILE — write the override, set SMOKE_GATEWAY.
smoke_write_ports_override() {
  SMOKE_GATEWAY="$(docker network inspect bridge \
    --format '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' \
    | awk '!found && /^[0-9.]+$/ { print; found = 1 } END { exit !found }')" || {
    printf 'smoke-ports: no IPv4 gateway found on the default docker bridge\n' >&2
    return 1
  }
  cat >"$1" <<EOF || return 1
# Generated at runtime by scripts/smoke-ports-lib.sh. Never commit this file.
services:
  caddy:
    ports: !override
      - "127.0.0.1:80:80"
      - "127.0.0.1:443:443"
      - "${SMOKE_GATEWAY}:80:80"
      - "${SMOKE_GATEWAY}:443:443"
EOF
}
