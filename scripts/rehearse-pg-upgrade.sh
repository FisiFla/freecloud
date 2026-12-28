#!/usr/bin/env bash
# rehearse-pg-upgrade.sh — rehearse the Postgres 16 -> 18 upgrade runbook
# (docs/DEPLOYMENT.md, "Upgrading Postgres 16 to 18") on a throwaway volume.
#
# Why: every other CI job starts on an empty database, so none of them would
# notice if an existing 16 install could no longer be moved to 18, or back.
#
# What it does:
#   1. Starts Postgres 16 with the old volume layout and seeds it: the
#      FreeCloud schema via `server migrate` plus rows, and a Keycloak realm
#      with a client and a user, created by the pinned Keycloak.
#   2. Takes a fingerprint and a dump, then checks the guards: the 18 image
#      must refuse the unmigrated volume, and pg-upgrade-volume.sh must
#      refuse a volume that is in use.
#   3. Upgrades with the runbook's own scripts, restores into 18 and requires
#      an identical fingerprint and only the two known restore errors.
#   4. On 18: `server migrate` is a no-op and the seeded user can log in.
#   5. Rolls back both ways: files put back (before cutover), and a dump
#      taken from 18 restored into 16 (after cutover).
#
# Postgres 18 is built from docker/postgres and runs with the hardening flags
# of docker-compose.prod.yml, so a change there that breaks startup on the
# production layout fails here too.
#
# Usage:
#   scripts/rehearse-pg-upgrade.sh
#   KEEP=1 scripts/rehearse-pg-upgrade.sh   # keep containers/volume/workdir
#
# Env knobs: PG_REHEARSE_PREFIX (docker name prefix, default
# pg1618-rehearsal), KC_PORT (host port, default 18082), WORKDIR.
#
# Requires: docker, curl. Exit code is non-zero if any check fails; every
# check prints a "RESULT PASS|FAIL <item>" line either way.

set -euo pipefail
umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PG_REHEARSE_PREFIX:-pg1618-rehearsal}"
KC_PORT="${KC_PORT:-18082}"
KEEP="${KEEP:-0}"
WORKDIR="${WORKDIR:-$(mktemp -d /tmp/pg1618-rehearsal.XXXXXX)}"
mkdir -p "$WORKDIR"

NET="$PREFIX-net"
VOL="$PREFIX-pgdata"
PG="$PREFIX-pg"
PG_BACK="$PREFIX-pg-back"
KC="$PREFIX-kc"
IMG18="$PREFIX/postgres:18"
IMG_BACKEND="$PREFIX/backend"
# The last Postgres 16 pin this repo shipped. Deliberately NOT refreshed with
# the other pins: this is the version operators upgrade FROM.
PG16_IMAGE="postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"
KC_IMAGE="$(sed -n 's/^FROM \(quay.io\/keycloak\/keycloak:[^ ]*\).*/\1/p' "$REPO_ROOT/docker/Dockerfile.keycloak")"
OLD_MOUNT="/var/lib/postgresql/data"
NEW_MOUNT="/var/lib/postgresql"
PASS="rehearsal-only"

FAILURES=0
result() { # $1 = PASS|FAIL, $2 = item, $3.. = evidence
  local status="$1" item="$2"; shift 2
  echo "RESULT $status $item $*"
  [ "$status" = "FAIL" ] && FAILURES=$((FAILURES + 1))
  return 0
}
log() { echo "==> $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

remove_all() {
  docker rm -fv "$KC" "$PG" "$PG_BACK" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "KEEP=1: leaving $PG, $PG_BACK, $KC, network $NET, volume $VOL and $WORKDIR"
    return 0
  fi
  remove_all
  docker rmi "$IMG18" "$IMG_BACKEND" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

for tool in docker curl; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool not on PATH"
done
[ -n "$KC_IMAGE" ] || die "could not read the Keycloak pin from docker/Dockerfile.keycloak"
remove_all # leftovers of a killed or KEEP=1 run

# ── Helpers ──────────────────────────────────────────────────────────────────

# run_pg <name> <image> [docker args] — flags mirror docker-compose.prod.yml.
run_pg() {
  local name="$1" image="$2"; shift 2
  docker run -d --name "$name" --network "$NET" \
    --read-only --security-opt no-new-privileges:true \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --cap-add SETGID --cap-add SETUID \
    --tmpfs /tmp --tmpfs /var/run/postgresql --tmpfs /var/lib/postgresql/ssl \
    -e POSTGRES_USER=freecloud -e POSTGRES_PASSWORD="$PASS" -e POSTGRES_DB=freecloud \
    -v "$REPO_ROOT/docker/postgres/init-keycloak-db.sql:/docker-entrypoint-initdb.d/init-keycloak-db.sql:ro" \
    "$@" "$image" >/dev/null
}

# TCP, not the socket: during first boot the image runs a temporary server
# that listens on the socket only.
wait_pg() {
  for _ in $(seq 1 120); do
    docker exec "$1" pg_isready -q -h 127.0.0.1 -U freecloud 2>/dev/null && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$1")" = "true" ] || break
    sleep 1
  done
  docker logs --tail 30 "$1" >&2 || true
  return 1
}
stop_pg() { docker stop -t 60 "$1" >/dev/null && docker rm -v "$1" >/dev/null; }
fingerprint() { docker exec -i "$1" sh < "$REPO_ROOT/scripts/pg-fingerprint.sh" > "$2"; }
dump() {
  docker exec "$1" pg_dumpall -U freecloud --clean --if-exists > "$2"
  # Not `tail -3`: recent versions add an \unrestrict line after the marker.
  grep -q 'PostgreSQL database cluster dump complete' <<< "$(tail -5 "$2")" || die "incomplete dump: $2"
}
# restore <container> <dump> <log> — psql keeps going on errors, as in the
# runbook; unexpected_errors decides whether they are acceptable.
restore() {
  docker exec -i "$1" psql -X -q -U freecloud -d postgres < "$2" > "$3" 2>&1 || true
}
unexpected_errors() {
  grep -E 'ERROR|FATAL|PANIC' "$1" \
    | grep -vE 'current user cannot be dropped|role "freecloud" already exists' || true
}
check_errors() { # <item> <unexpected error lines>
  if [ -z "$2" ]; then result PASS "$1" "only the expected ones"; else result FAIL "$1" "$2"; fi
}
compare() { # <item> <before> <after>
  if diff "$2" "$3" > "$WORKDIR/$1.diff"; then
    result PASS "$1" "identical ($(grep -c 'rows=' "$2") tables)"
  else
    result FAIL "$1" "fingerprints differ:"; cat "$WORKDIR/$1.diff"
  fi
}
migrate() {
  docker run --rm --network "$NET" \
    -e DATABASE_URL="postgres://freecloud:$PASS@$PG:5432/freecloud?sslmode=$1" \
    "$IMG_BACKEND" migrate
}
run_kc() {
  docker run -d --name "$KC" --network "$NET" -p "127.0.0.1:$KC_PORT:8080" \
    -e KC_DB=postgres -e KC_DB_URL="jdbc:postgresql://$PG:5432/keycloak" \
    -e KC_DB_USERNAME=freecloud -e KC_DB_PASSWORD="$PASS" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$PASS" \
    "$KC_IMAGE" start-dev >/dev/null
  for _ in $(seq 1 120); do
    curl -sf -o /dev/null "http://127.0.0.1:$KC_PORT/realms/master" && return 0
    sleep 2
  done
  docker logs --tail 40 "$KC" >&2
  return 1
}
kc_login() {
  local body
  body="$(curl -s -d grant_type=password -d client_id=probe -d username=alice -d "password=$PASS" \
    "http://127.0.0.1:$KC_PORT/realms/freecloud/protocol/openid-connect/token")" || return 1
  [[ "$body" == *'"access_token"'* ]]
}

# ── Images ───────────────────────────────────────────────────────────────────
log "building Postgres 18 (docker/postgres) and the backend"
docker build -q -t "$IMG18" "$REPO_ROOT/docker/postgres" >/dev/null
docker build -q -t "$IMG_BACKEND" "$REPO_ROOT/backend" >/dev/null
docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null

# ── Seed on 16 ───────────────────────────────────────────────────────────────
log "seeding Postgres 16 on the old layout"
run_pg "$PG" "$PG16_IMAGE" -v "$VOL:$OLD_MOUNT"
wait_pg "$PG" || die "Postgres 16 did not start"
migrate disable > "$WORKDIR/migrate-16.log" 2>&1 || { cat "$WORKDIR/migrate-16.log"; die "migrate failed on 16"; }
docker exec -i "$PG" psql -X -q -v ON_ERROR_STOP=1 -U freecloud -d freecloud <<'SQL'
insert into users (keycloak_user_id, email, first_name, last_name, department)
select gen_random_uuid(), 'user' || i || '@example.test', 'Üser', 'No ' || i, 'Engineering'
from generate_series(1, 500) i;
SQL
run_kc || die "Keycloak did not start on 16"
docker exec -i -e PASS="$PASS" "$KC" bash -eu > "$WORKDIR/kc-seed.log" 2>&1 <<'SH' || { cat "$WORKDIR/kc-seed.log"; die "Keycloak seeding failed"; }
kc() { /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }
kc config credentials --server http://localhost:8080 --realm master --user admin --password "$PASS"
kc create realms -s realm=freecloud -s enabled=true
kc create clients -r freecloud -s clientId=probe -s publicClient=true -s directAccessGrantsEnabled=true
kc create users -r freecloud -s username=alice -s enabled=true -s email=alice@example.test \
  -s emailVerified=true -s firstName=Alice -s lastName=Test
kc set-password -r freecloud --username alice --new-password "$PASS"
SH
kc_login || die "seeded user cannot log in on 16"
docker stop "$KC" >/dev/null && docker rm "$KC" >/dev/null

# ── Back up, check the guards ────────────────────────────────────────────────
fingerprint "$PG" "$WORKDIR/before.txt"
dump "$PG" "$WORKDIR/cluster-16.sql"
log "seeded: $(grep -c 'rows=' "$WORKDIR/before.txt") tables, dump $(wc -c < "$WORKDIR/cluster-16.sql" | tr -d ' ') bytes"

if "$REPO_ROOT/scripts/pg-upgrade-volume.sh" set-aside "$VOL" > "$WORKDIR/in-use.log" 2>&1; then
  die "pg-upgrade-volume.sh moved the files of a RUNNING server"
elif grep -q 'is in use by' "$WORKDIR/in-use.log"; then
  result PASS guard-in-use "refused while Postgres is running"
else
  result FAIL guard-in-use "$(cat "$WORKDIR/in-use.log")"
fi
stop_pg "$PG"

run_pg "$PG" "$IMG18" -v "$VOL:$NEW_MOUNT"
rc="$(timeout 60 docker wait "$PG" || echo still-running)"
if [ "$rc" = "1" ] && [[ "$(docker logs "$PG" 2>&1)" == *'there appears to be PostgreSQL data in'* ]]; then
  result PASS guard-unmigrated "18 refuses to start on 16 data"
else
  result FAIL guard-unmigrated "expected exit 1 with the old-data error, got: $rc"
fi
docker rm -fv "$PG" >/dev/null

# ── Upgrade ──────────────────────────────────────────────────────────────────
log "upgrading"
"$REPO_ROOT/scripts/pg-upgrade-volume.sh" set-aside "$VOL"
run_pg "$PG" "$IMG18" -v "$VOL:$NEW_MOUNT"
wait_pg "$PG" || die "Postgres 18 did not start"
major="$(docker exec "$PG" psql -U freecloud -d postgres -Atc 'show server_version')"
case "$major" in 18.*) result PASS server-version "$major" ;; *) result FAIL server-version "$major" ;; esac

restore "$PG" "$WORKDIR/cluster-16.sql" "$WORKDIR/restore-18.log"
errors="$(unexpected_errors "$WORKDIR/restore-18.log")"
check_errors restore-errors "$errors"
docker exec "$PG" vacuumdb -U freecloud --all --analyze-in-stages -q
fingerprint "$PG" "$WORKDIR/after.txt"
compare data-on-18 "$WORKDIR/before.txt" "$WORKDIR/after.txt"

# ── Use it on 18 ─────────────────────────────────────────────────────────────
if migrate require > "$WORKDIR/migrate-18.log" 2>&1; then
  fingerprint "$PG" "$WORKDIR/after-migrate.txt"
  compare migrate-noop-on-18 "$WORKDIR/before.txt" "$WORKDIR/after-migrate.txt"
else
  result FAIL migrate-noop-on-18 "$(tail -3 "$WORKDIR/migrate-18.log")"
fi
if run_kc && kc_login; then
  result PASS keycloak-login-on-18 "seeded user got a token"
else
  result FAIL keycloak-login-on-18 "no token"
fi
docker rm -fv "$KC" >/dev/null

# ── Roll back, after cutover: dump 18, restore into 16 ───────────────────────
log "rolling back"
fingerprint "$PG" "$WORKDIR/cutover.txt"
dump "$PG" "$WORKDIR/cluster-18.sql"
stop_pg "$PG"
run_pg "$PG_BACK" "$PG16_IMAGE"
wait_pg "$PG_BACK" || die "scratch Postgres 16 did not start"
restore "$PG_BACK" "$WORKDIR/cluster-18.sql" "$WORKDIR/restore-16.log"
errors="$(unexpected_errors "$WORKDIR/restore-16.log" | grep -v 'unrecognized configuration parameter "transaction_timeout"' || true)"
check_errors rollback-dump-errors "$errors"
fingerprint "$PG_BACK" "$WORKDIR/back-dump.txt"
compare rollback-from-18-dump "$WORKDIR/cutover.txt" "$WORKDIR/back-dump.txt"
stop_pg "$PG_BACK"

# ── Roll back, before cutover: put the files back ────────────────────────────
"$REPO_ROOT/scripts/pg-upgrade-volume.sh" put-back "$VOL"
run_pg "$PG" "$PG16_IMAGE" -v "$VOL:$OLD_MOUNT"
if wait_pg "$PG"; then
  fingerprint "$PG" "$WORKDIR/back-files.txt"
  compare rollback-files "$WORKDIR/before.txt" "$WORKDIR/back-files.txt"
else
  result FAIL rollback-files "Postgres 16 did not start on the put-back files"
fi
stop_pg "$PG"

# A second attempt must work after a rollback.
if "$REPO_ROOT/scripts/pg-upgrade-volume.sh" set-aside "$VOL" \
  && run_pg "$PG" "$IMG18" -v "$VOL:$NEW_MOUNT" && wait_pg "$PG"; then
  result PASS retry-after-rollback "set aside again, 18 starts"
else
  result FAIL retry-after-rollback "second attempt failed"
fi

echo
if [ "$FAILURES" -gt 0 ]; then
  echo "$FAILURES check(s) FAILED"
  exit 1
fi
echo "all checks passed"
