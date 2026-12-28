#!/usr/bin/env bash
# pg-upgrade-volume.sh — move the Postgres 16 files inside the pgdata volume
# out of the way before a 16 -> 18 upgrade, or put them back to roll back.
#
# Usage:
#   scripts/pg-upgrade-volume.sh set-aside <volume>
#   scripts/pg-upgrade-volume.sh put-back  <volume>
#
# set-aside  moves the 16 cluster from the volume root to pg16-pre-upgrade/,
#            so the 18 image initialises an empty cluster next to it.
# put-back   moves it back to the volume root. The abandoned 18 cluster is
#            kept under pg18-abandoned/<timestamp>/, never deleted.
#
# Only renames within the volume: no data is copied or removed. Refuses to
# run while any container uses the volume, or when the volume is not in the
# exact state the action expects. This is one step of a longer procedure
# that needs a dump first — see "Upgrading Postgres 16 to 18" in
# docs/DEPLOYMENT.md.
#
# Requires: docker.

set -euo pipefail

# Same pin as docker/postgres/Dockerfile; used only for its shell.
PG_IMAGE="postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5"

ACTION="${1:-}"
VOL="${2:-}"
if [ $# -ne 2 ] || { [ "$ACTION" != "set-aside" ] && [ "$ACTION" != "put-back" ]; }; then
  echo "Usage: scripts/pg-upgrade-volume.sh set-aside|put-back <volume>" >&2
  exit 1
fi

# `docker run -v` would silently create a missing volume.
docker volume inspect "$VOL" >/dev/null 2>&1 \
  || { echo "ERROR: no such volume: $VOL (see: docker volume ls)" >&2; exit 1; }

USERS="$(docker ps --filter "volume=$VOL" --format '{{.Names}}' | paste -sd' ' -)"
[ -z "$USERS" ] \
  || { echo "ERROR: volume $VOL is in use by: $USERS — stop it first" >&2; exit 1; }

docker run --rm -i --network none --entrypoint sh -v "$VOL:/v" "$PG_IMAGE" -s "$ACTION" <<'SH'
set -eu
cd /v
die() { echo "ERROR: $*" >&2; exit 1; }
OLD=pg16-pre-upgrade

case "$1" in
set-aside)
  [ ! -e "$OLD" ] || die "$OLD already exists: files were already set aside"
  [ -f PG_VERSION ] || die "no Postgres cluster at the volume root"
  [ "$(cat PG_VERSION)" = 16 ] || die "expected a Postgres 16 cluster, found $(cat PG_VERSION)"
  [ ! -e 18/docker/PG_VERSION ] || die "the volume already holds a Postgres 18 cluster"
  mkdir "$OLD"
  chown postgres:postgres "$OLD"
  chmod 700 "$OLD"
  for f in $(ls -A); do
    case "$f" in
      "$OLD" | pg18-abandoned | 18 | ssl | data) ;;
      *) mv "$f" "$OLD/" ;;
    esac
  done
  echo "Postgres 16 files are now in $OLD/"
  ;;
put-back)
  [ -f "$OLD/PG_VERSION" ] || die "no set-aside cluster in $OLD/"
  [ ! -e PG_VERSION ] || die "there is already a cluster at the volume root"
  if [ -e 18 ]; then
    keep="pg18-abandoned/$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir -p "$keep"
    mv 18 "$keep/"
    echo "Postgres 18 files are now in $keep/"
  fi
  for f in $(ls -A "$OLD"); do mv "$OLD/$f" .; done
  rmdir "$OLD"
  echo "Postgres 16 files are back at the volume root"
  ;;
esac
SH
