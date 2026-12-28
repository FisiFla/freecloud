#!/bin/sh
# pg-fingerprint.sh — print a comparable fingerprint of both FreeCloud
# databases: row count + content hash per table, sequence positions, and
# index/constraint/trigger counts. Two servers holding the same data print
# the same text, whatever their major version.
#
# Runs INSIDE the postgres container, on stdin, so the host needs no client:
#   docker compose -f docker/docker-compose.prod.yml exec -T postgres sh \
#     < scripts/pg-fingerprint.sh > before.txt
#
# Read-only. Fails (non-zero) on any SQL error or a database without tables,
# so two broken runs can never compare as "identical".
# Used by the Postgres upgrade runbook (docs/DEPLOYMENT.md) and its nightly
# drill (scripts/rehearse-pg-upgrade.sh).

# shellcheck disable=SC3040  # busybox ash (alpine) supports pipefail
set -euo pipefail

q() { psql -X -q -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-freecloud}" -d "$1" -At; }

for db in freecloud keycloak; do
  tables=$(echo "select count(*) from pg_class where relkind = 'r' and relnamespace = 'public'::regnamespace" | q "$db")
  [ "$tables" -gt 0 ] || { echo "ERROR: database $db has no tables" >&2; exit 1; }
  echo "$db tables=$tables"

  # One generated SELECT per table; rows are hashed in a server-independent
  # order (hash under the C collation), so physical order does not matter.
  q "$db" <<'SQL' | q "$db" | sed "s/^/$db./"
select format(
  'select %L || '' rows='' || count(*) || '' md5='' || coalesce(md5(string_agg(md5(t::text), '''' order by md5(t::text) collate "C")), ''-'') from public.%I t;',
  relname, relname)
from pg_class
where relkind = 'r' and relnamespace = 'public'::regnamespace
order by relname collate "C";
SQL

  # contype 'n': 18 records NOT NULL as constraints, 16 does not.
  q "$db" <<'SQL' | sed "s/^/$db /"
select 'seq ' || sequencename || '=' || coalesce(last_value::text, 'unused')
from pg_sequences where schemaname = 'public' order by sequencename collate "C";
select 'indexes=' || count(*) from pg_indexes where schemaname = 'public';
select 'constraints=' || count(*) from pg_constraint
where contype <> 'n' and connamespace = 'public'::regnamespace;
select 'triggers=' || count(*) from pg_trigger where not tgisinternal;
SQL
done
