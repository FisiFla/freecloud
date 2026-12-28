# FreeCloud Deployment & Operations

This is the operator runbook for a self-hosted production deployment using
`docker/docker-compose.prod.yml`.

## Prerequisites

- A host with Docker + the Compose plugin.
- **Three DNS records** pointing at the host (dashboard, API, Keycloak). Caddy
  obtains TLS certificates for each automatically, so they must resolve publicly.
- A real FleetDM instance (the production stack does **not** include the mock).

## Configure

```bash
cp .env.prod.example .env.prod
# Edit .env.prod — only the fields below are required.
```

### Required fields in .env.prod

| Variable | Purpose |
|---|---|
| `DASHBOARD_DOMAIN` / `API_DOMAIN` / `KC_DOMAIN` | Public hostnames Caddy serves + gets TLS for |
| `DASHBOARD_PUBLIC_URL` / `KC_PUBLIC_URL` | The `https://` URLs for the dashboard and Keycloak (no API URL: the browser uses the same-origin BFF) |
| `FLEET_URL` | Real FleetDM API endpoint |
| `FLEET_API_TOKEN` (in `.secrets/secrets.env`, **not** `.env.prod`) | Token from the FleetDM instance. Hand-added key: the generator mirrors it to `.secrets/files/fleet_api_token` and the backend reads it via `FLEET_API_TOKEN_FILE`. Required — the backend refuses to start without it. |
| `POSTURE_CHECK_ENABLED` | Device-posture enforcement at login. **Defaults to `true`** in the production stack — a stack that forgets the variable must not silently run without posture checks. Set it to `false` only deliberately. Bootstrap window: while zero device mappings exist system-wide, an admin-role user with no enrolled device can still log in (app policy conditions still bind); the window closes at the first enrollment, so the first admin should enroll their own device promptly. |

### Auto-generated secrets (do not set manually)

The following are generated automatically on first boot by the `secrets-init`
container and stored in `.secrets/secrets.env`. You do not set them in `.env.prod`:

`POSTGRES_PASSWORD`, `AUTH_SECRET`, `SCIM_BEARER_TOKEN`, `SETUP_TOKEN`, `ACCESS_EVAL_TOKEN`,
`FLEET_WEBHOOK_SECRET`, `KC_ADMIN_PASSWORD`, `PROVISIONING_MASTER_KEY`, `REDIS_PASSWORD`

The same values are also written one-per-file under `.secrets/files/`. The
production compose mounts them as Docker secrets and the services read them
through the `<VAR>_FILE` convention, so the values are **not** visible in
`docker inspect` or `/proc/<pid>/environ`. The backend additionally supports
`<VAR>_VAULT_PATH` (HashiCorp Vault) — see [docs/SECRETS.md](SECRETS.md).

`.secrets/` is created with mode `0700` and the secret files are owned by the
operator running `make prod-up` (the generator runs as your uid, not as root),
so `make prod-up` can read them on a Linux host. Run the documented
`make prod-up` / `make prod-secrets-init` entry points rather than invoking
`docker compose` directly, otherwise the files are created as root and the
next `make prod-up` fails with "Permission denied".

The `KEYCLOAK_CLIENT_SECRET` is self-managed by the Epic A bootstrap and is not
stored in `.secrets/secrets.env`.

`FLEET_API_TOKEN` is the one operator-provided secret in `.secrets/secrets.env`:
add a `FLEET_API_TOKEN=<token>` line by hand (before or after the first
`make prod-secrets-init` — the generator preserves hand-added keys and mirrors
the value to `.secrets/files/fleet_api_token` on every run). The backend
reads it via `FLEET_API_TOKEN_FILE`, so it never appears in
`docker inspect`.

The Postgres password likewise never appears in `docker inspect`: `DATABASE_URL`
in the compose file carries no password — the backend and `migrate` inject it
from `DATABASE_PASSWORD_FILE` (the same `postgres_password` Docker secret the
`postgres` service reads) at config load.

### Rotating secrets

**Do not delete `.secrets/secrets.env`.** The generator only fills in the
*missing* keys and preserves every existing value, so deleting the file
regenerates the database and Keycloak passwords and breaks the running
cluster. Rotate one secret at a time instead.

Every line in `.secrets/secrets.env` must match
`^[A-Z_][A-Z0-9_]*=[A-Za-z0-9_./+=:@-]*$` — the file is shell-sourced by the
Makefile, so spaces, quotes, `$`, backticks and other shell metacharacters
are rejected with an error instead of being interpreted. Replacement values
you pick by hand (and every hand-added key below) must stay inside that
charset: letters, digits and `_ . / + = : @ -`. A Slack webhook URL or API
token passes as-is.

| Secret | How to rotate | Effect |
|---|---|---|
| `AUTH_SECRET` | Remove the `AUTH_SECRET=` line from `.secrets/secrets.env`, run `make prod-secrets-init`, restart the frontend. | All dashboard sessions are invalidated. |
| `SCIM_BEARER_TOKEN` | Remove the line, re-run `make prod-secrets-init`, restart the backend. Update the SCIM client that calls you. | Inbound SCIM requests with the old token are rejected. |
| `ACCESS_EVAL_TOKEN` | Remove the line, re-run `make prod-secrets-init`, restart the backend **and** Keycloak. | The posture SPI can no longer evaluate access. |
| `FLEET_WEBHOOK_SECRET` | Remove the line, re-run `make prod-secrets-init`, restart the backend, and update the webhook secret in Fleet. | Enrollment callbacks with the old secret are rejected. Also rotates the device-cookie signing key unless `DEVICE_COOKIE_SECRET` is set. |
| `PROVISIONING_MASTER_KEY` | Remove the line, re-run `make prod-secrets-init`, restart the backend, and re-enter the connector tokens in Settings → Integrations. | Stored connector secrets have to be re-entered (they can no longer be decrypted). |
| `REDIS_PASSWORD` | Remove the line, re-run `make prod-secrets-init`, then recreate **both** the redis and backend services (`make prod-up`). | Rate-limit counters reset; in-flight requests may briefly see stale limits. The backend reads the password once at config load and redis reads it once at start, so both must pick up the new file together. |
| `POSTGRES_PASSWORD` | **Not rotatable by re-running the generator** — the Postgres image applies the password only when the data directory is empty. Change it in the database and update the file:<br>`ALTER ROLE freecloud WITH PASSWORD '<new>';`<br>then set `POSTGRES_PASSWORD=<new>` in `.secrets/secrets.env`, re-run `make prod-secrets-init` and restart the backend. | The backend must be restarted with the new DSN. |
| `KC_ADMIN_PASSWORD` | **Not rotatable by re-running the generator** — Keycloak stores the admin password in its own database after first boot. Change it with `kcadm` over the **internal** Keycloak port (see [Keycloak admin access](#keycloak-admin-access-internal-only); the public URL 404s admin paths), then update `.secrets/secrets.env` the same way as above. | The Keycloak master-realm admin password changes. |

After changing anything in `.secrets/secrets.env`, re-run
`make prod-secrets-init` so the per-key secret files are refreshed, then
recreate the affected services (`make prod-up`).

### Keycloak admin access (internal only)

The public Keycloak vhost returns **404** for `/admin`, `/admin/*`,
`/realms/master` and `/realms/master/*` (`@kcadmin` in `docker/Caddyfile` —
the bare paths are blocked too, otherwise `/realms/master` would still
answer master-realm metadata publicly). The admin console and any
master-realm `kcadm` call against the public `KC_PUBLIC_URL` therefore
fail — administer Keycloak from inside the compose network instead.

From a shell on the host (repo root), with the secrets loaded:

```bash
# Opens a subshell with the secrets exported (never `. secrets.env`: sourcing
# would execute the file). `exit` when done.
scripts/load-secrets-env.sh .secrets/secrets.env -- bash
KC="docker compose -f docker/docker-compose.prod.yml --env-file .env.prod exec -T keycloak"
$KC /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 \
  --realm master --user admin --password "$KC_ADMIN_PASSWORD"
# Example: rotate the master-realm admin password, then store the new value in
# .secrets/secrets.env, re-run `make prod-secrets-init`, and `make prod-up`.
$KC /opt/keycloak/bin/kcadm.sh set-password -r master --username admin \
  --new-password "$NEW_KC_ADMIN_PASSWORD"
```

`http://localhost:8080` here is Keycloak's own HTTP listener as seen from
inside its container (`KC_HTTP_ENABLED=true`, no host port published), so the
traffic never passes through Caddy. For the browser-based admin console,
forward the container's port over SSH — from your laptop, with `$KC_IP` the
container's bridge address (`docker inspect` it on the host first):

```bash
ssh -N -L 8080:$KC_IP:8080 <host>
```

then open `http://localhost:8080/admin`. Do not publish Keycloak's port or
punch a hole in the Caddy `@kcadmin` block for this (the Caddyfile comments
show a temporary IP-allowlist snippet for emergencies — revert it after).

### Optional: `DEVICE_COOKIE_SECRET`

Set in `.secrets/secrets.env` (the generator preserves hand-added keys) to
HMAC-sign device-identity cookies independently of `FLEET_WEBHOOK_SECRET`.
Unset = fall back to the Fleet webhook secret (see `docs/SECRETS.md`). The
backend reads it via `DEVICE_COOKIE_SECRET_FILE`, so the value never appears
in `docker inspect`.

### Fleet teams multi-tenant mapping (`fleet_team_orgs`)

New teams created via FreeCloud are recorded in `fleet_team_orgs` and
namespaced `{org_id}/{name}` in Fleet. Non–system-admins only list/mutate
mapped teams.

**Backfill unmapped legacy Fleet teams** into the Default Org (operator SQL,
run against FreeCloud Postgres after Migration046):

```sql
-- Example: map known Fleet team IDs into the default organization.
-- Replace (1),(2) with real Fleet team IDs from your Fleet UI/API.
INSERT INTO fleet_team_orgs (fleet_team_id, org_id, team_name)
VALUES
  (1, '00000000-0000-0000-0000-000000000001', 'legacy-team-1'),
  (2, '00000000-0000-0000-0000-000000000001', 'legacy-team-2')
ON CONFLICT (fleet_team_id) DO UPDATE
  SET org_id = EXCLUDED.org_id, team_name = EXCLUDED.team_name;
```

### Fleet, SMTP, and Identity Providers

These are configured **in-app** after first login — not via environment variables:

- **Settings → Fleet** — Fleet API URL and token (override the env-var values at runtime).
- **Settings → SMTP** — outbound email for notifications and invitations.
- **Settings → Identity Providers** — OIDC/SAML federation sources (Google Workspace,
  Azure AD, Okta, …).

The email channel has an env-var gate: the backend only wires the email
notifier when `NOTIFY_EMAIL=true` (default `false`). Set `NOTIFY_EMAIL=true` in
`.env.prod` to enable it. The SMTP settings saved in-app are the source of
truth; the `SMTP_*` variables in `.env.prod` are only a fallback for the case
where no SMTP configuration has been saved yet:

```bash
NOTIFY_EMAIL=true
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_FROM=freecloud@example.com
SMTP_TO=admin@example.com
SMTP_PASSWORD=CHANGE_ME
```

The same flag pattern applies to the other channels: `NOTIFY_SLACK` and
`NOTIFY_WEBHOOK` + `WEBHOOK_URL` + `WEBHOOK_SECRET` (`.env.prod` variables).
`SLACK_WEBHOOK_URL` itself, however, is a secret: set it as a hand-added key
in `.secrets/secrets.env`, not in `.env.prod` — the backend reads it via
`SLACK_WEBHOOK_URL_FILE` (see "Upgrade notes: secrets moved to files").

## Deploy

```bash
make prod-pull      # fetch the pinned release images (FREECLOUD_VERSION)
make prod-up        # docker compose ... up -d (no build; source deploys: make prod-build first)
```

Startup sequence (all automatic, single command):

- A one-shot `migrate` container applies database migrations under an advisory
  lock, then exits; the backend only **verifies** the schema version at startup
  and refuses to serve if it is behind (`WAIT_FOR_SCHEMA_TIMEOUT` optionally
  makes it poll-wait instead).
- The backend self-bootstraps Keycloak: creates the `freecloud` realm, roles,
  and the `freecloud-service` confidential client, and registers the client
  secret it generated (no manual `make kc-setup` required).
- A dedicated `redis` container backs the shared rate limiter. `REDIS_URL` is
  **required in production** — the backend fails closed at startup without it
  (it is pre-wired in the prod compose file; nothing to configure). Redis is
  password-authenticated: `REDIS_PASSWORD` is auto-generated into
  `.secrets/secrets.env`, redis reads it from its secret file at start, and
  the backend injects it into its password-less `REDIS_URL` at config load
  (see "Redis password" below). Nothing else uses this Redis.

There is **no** `setup_realm.sh` script to run. Do not run `make kc-setup` — it
has been removed.

### First login

Open `https://app.example.com`. You will be redirected to the setup wizard (`/setup`)
on a fresh database. Create your first admin account there, pasting the one-time
`SETUP_TOKEN` from `.secrets/secrets.env` on the server into the Setup token field.
After provisioning you may delete the token from `.secrets/secrets.env` (setup then
returns `409` anyway). On subsequent boots the
wizard is skipped automatically (the realm is already provisioned).

### Verify

```bash
curl -fsS https://api.example.com/healthz     # liveness -> 200
curl -fsS https://api.example.com/readyz      # readiness (DB + Keycloak) -> 200
```

`/metrics` is exposed by the backend for Prometheus, but the bundled Caddyfile
returns 404 for public API traffic by default. Expose it only on an internal
network or behind authentication if you add scraping.

## PostgreSQL TLS (sslmode)

The Postgres image in this stack generates a **self-signed** server certificate
on first boot (`docker/postgres/tls-entrypoint.sh`) and the production DSN
uses `sslmode=require`:

```
postgres://freecloud:<password>@postgres:5432/freecloud?sslmode=require
```

What that buys you, and what it does not:

- **Yes:** the connection is encrypted, so the password and the data are not
  readable on the wire.
- **No:** `sslmode=require` does **not** verify the server certificate. Any
  container that can reach `postgres` on the Compose network can present its
  own certificate and man-in-the-middle the connection. The encryption is only
  meaningful against an attacker who cannot reach the internal network.

This is a deliberate trade-off for a single-host deployment where the database
is only reachable from the other containers on the Compose bridge network. If
your threat model includes a compromised container on that network, strengthen
it to `verify-full` with a CA you control:

1. Create a CA and a server certificate for the `postgres` hostname
   (`openssl` with a `subjectAltName` of `postgres`), and store the CA
   certificate on the host.
2. Mount the CA certificate into the containers that connect to the database
   (`backend` and `migrate`), e.g. add to the `volumes:` list of both services:
   `./postgres/ca.crt:/etc/freecloud/postgres-ca.crt:ro`.
3. Point the DSN at the CA and require full verification:
   `?sslmode=verify-full&sslrootcert=/etc/freecloud/postgres-ca.crt`.
4. Configure Postgres to use the CA-signed certificate (replace the
   self-signed one in `docker/postgres/tls-entrypoint.sh`).

Note that the backend image is built from `backend/Dockerfile` and the
`sslrootcert` path has to exist inside it, so the certificate has to be
mounted (as above) rather than baked into the image.

## Backup & Restore

Postgres holds the authoritative user↔Keycloak mappings, the audit log, **and**
Keycloak's own realm data, so back up the whole cluster.

Quick reference:

```bash
# Backup
DATABASE_URL=postgres://user:pass@host:5432/freecloud \
  scripts/backup.sh /var/backups/freecloud/

# Verify a backup (restore to scratch DB + assert row counts)
DATABASE_URL=postgres://... SCRATCH_DATABASE_URL=postgres://scratch.../postgres \
  scripts/verify-restore.sh
```

For the full runbook (restore steps, cron scheduling, retention policy) see
[docs/BACKUP_RESTORE.md](BACKUP_RESTORE.md). **Test a restore periodically** —
an untested backup is not a backup.

## Upgrades

The production stack runs the published release images (`backend`/`migrate`,
`frontend`, `keycloak`) pinned by `FREECLOUD_VERSION` in `.env.prod` (the
release tag without its leading `v`, e.g. `1.8.0` for git tag `v1.8.0`).

1. Back up first: `make prod-backup`.
2. Set `FREECLOUD_VERSION=<new tag, no v>` in `.env.prod`.
3. Pull the new release images: `make prod-pull`.
4. Deploy: `make prod-up`. The one-shot `migrate` container applies any new
   migrations before the backend starts; check
   `docker compose -f docker/docker-compose.prod.yml logs migrate` if the
   backend reports the schema is behind.
5. Verify: `curl -fsS https://api.example.com/readyz` returns 200 (your API
   domain), the dashboard loads and a login succeeds, and
   `GET https://app.example.com/api/version` (your dashboard domain) reports
   the new tag.

**Rollback:** set `FREECLOUD_VERSION` back to the previous release in
`.env.prod`, then `make prod-pull` and `make prod-up`.

> **Warning — database migrations are forward-only.** If the failed upgrade's
> `migrate` step applied schema changes, rolling the images back alone is
> **not** enough: the older backend will face a newer schema. In that case
> restore the pre-upgrade backup bundle first (see
> [docs/BACKUP_RESTORE.md](BACKUP_RESTORE.md)), then roll the images back.
> You can tell whether migrations ran from the `migrate` service's logs from
> the upgrade (`docker compose -f docker/docker-compose.prod.yml logs
> migrate` shows the migrations it applied) and from the release notes for
> the version you upgraded to.

The Postgres image (`freecloud-postgres:18-local`) is built on the host from
`docker/postgres/`; it is intentionally not published and not versioned by
`FREECLOUD_VERSION`. `make prod-up` only builds it when that tag is missing.

If the GHCR packages are private, run `docker login ghcr.io` on the host
(with a token that can read packages) before `make prod-pull`.

### Upgrading Postgres 16 to 18

Releases after v1.8.0 run Postgres 18; v1.8.0 and earlier ran 16. A new
install needs nothing. An existing one needs its data moved **once**, with
downtime. If you skip this, nothing is lost: Postgres 18 refuses to start on
the old files (`there appears to be PostgreSQL data in: /var/lib/postgresql`)
until you follow the steps below or go back to the old release.

You need free disk space for about twice the size of the database. The old
files stay in the `pgdata` volume until you delete them in step 7. The whole
procedure, including both rollbacks, is rehearsed nightly by
`scripts/rehearse-pg-upgrade.sh`. For a large database, time it on a copy
first.

**1. Prepare**, still on the old release, in the deployment checkout:

```bash
NEW=vX.Y.Z                    # the release you are upgrading to
WORK=/root/pg18-upgrade; install -d -m 700 "$WORK"
git fetch --tags
for f in pg-fingerprint.sh pg-upgrade-volume.sh; do git show "$NEW:scripts/$f" > "$WORK/$f"; done
dc() { scripts/load-secrets-env.sh .secrets/secrets.env -- \
  docker compose -f docker/docker-compose.prod.yml --env-file .env.prod "$@"; }
VOL=$(docker inspect "$(dc ps -q postgres)" \
  --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}'); echo "$VOL"
```

The last line must print one volume name, normally `docker_pgdata`. Keep this
shell open: later steps use these variables.

**2. Stop everything that writes, then back up.** Stop your own backup jobs
too.

```bash
sudo systemctl stop freecloud-backup.timer    # if you installed it
dc stop caddy frontend backend keycloak
BACKUP_PASSPHRASE=... make prod-backup BACKUP_DIR="$WORK"
dc exec -T postgres sh < "$WORK/pg-fingerprint.sh" > "$WORK/before.txt" && cat "$WORK/before.txt"
dc exec -T postgres pg_dumpall -U freecloud --clean --if-exists > "$WORK/cluster.sql"
tail -5 "$WORK/cluster.sql"    # must include "PostgreSQL database cluster dump complete"
```

Copy the encrypted bundle off the host before you continue. `cluster.sql` is
**unencrypted** production data: keep it in this root-only directory.

**3. Set the old files aside.** The script only renames files inside the
volume, and stops with an error if the volume is in use or does not hold a
Postgres 16 cluster.

```bash
dc stop postgres
bash "$WORK/pg-upgrade-volume.sh" set-aside "$VOL"
```

**4. Switch to the new release and start only Postgres.**

```bash
git checkout "$NEW"           # and set FREECLOUD_VERSION in .env.prod
make prod-pull
dc build postgres
dc up -d postgres
until dc exec -T postgres pg_isready -q -h 127.0.0.1 -U freecloud; do sleep 2; done
dc exec -T postgres postgres --version    # must say 18
```

**5. Restore and compare.**

```bash
dc exec -T postgres psql -X -q -U freecloud -d postgres < "$WORK/cluster.sql" > "$WORK/restore.log" 2>&1
grep -E 'ERROR|FATAL' "$WORK/restore.log"
dc exec -T postgres vacuumdb -U freecloud --all --analyze-in-stages
dc exec -T postgres sh < "$WORK/pg-fingerprint.sh" > "$WORK/after.txt" \
  && diff "$WORK/before.txt" "$WORK/after.txt" && echo IDENTICAL
```

Exactly two errors are expected: `current user cannot be dropped` and
`role "freecloud" already exists`. **On any other error, or without the word
`IDENTICAL`, roll back.**

**6. Start the rest:** `make prod-up`, then verify as in step 5 of
[Upgrades](#upgrades). Take a new backup and turn the timer back on.

**7. After a week without problems**, delete `$WORK/cluster.sql` and the old
files, which are in `pg16-pre-upgrade/` inside the volume.

Backups taken from the host with `scripts/backup.sh` need `pg_dumpall` 18 or
newer from now on: older versions refuse to dump a newer server.
`make prod-backup` is not affected.

**Rolling back before users are back on** (up to step 6) loses nothing:

```bash
dc down
bash "$WORK/pg-upgrade-volume.sh" put-back "$VOL"
git checkout <old tag>        # and set FREECLOUD_VERSION back
make prod-pull && make prod-up
```

If the new release's `migrate` step already ran, that is fine here: the files
you put back predate it.

**Rolling back after users are back on** the same way would lose everything
written since. Instead, stop the writers as in step 2, take a second dump from
18 (`"$WORK/cluster-18.sql"`), do the rollback above but start only Postgres
(`dc up -d postgres`), restore the second dump as in step 5, then run
`make prod-up`. Errors about the unknown parameter `transaction_timeout` are
harmless here. This only works if the new release applied no FreeCloud schema
migrations (see the warning above); otherwise the old backend faces a newer
schema.

**Development stacks** (`docker-compose.yml`, `docker-compose.localhost.yml`)
use the same new layout. If you do not need the data, reset the stack with
`docker compose -f <file> down -v`.

### Upgrading from v1.7.0

v1.7.0 was deployed by building from source, on Keycloak 25, with secrets
in an env file. Moving to v1.8.0 or later is therefore a checkout change
as well as a version bump. Drilled end to end on 2026-11-15 (see
[docs/PRODUCTION_READINESS.md](PRODUCTION_READINESS.md)):

If the target release is newer than v1.8.0, upgrade to v1.8.0 with these steps
first, then follow [Upgrading Postgres 16 to 18](#upgrading-postgres-16-to-18).

1. Back up both databases, `.secrets/` and `.env.prod`.
2. Check out the new release tag in the deployment checkout.
3. Add `FREECLOUD_VERSION=<new tag, no v>` to `.env.prod` and move
   `FLEET_API_TOKEN` from `.env.prod` to `.secrets/secrets.env` (table
   below).
4. `make prod-pull`, then `make prod-up`. The migrate job applies the new
   schema migrations and Keycloak migrates its database from 25 to 26 on
   first start.
5. The first sign-in of an admin created by the v1.7.0 setup wizard shows
   Keycloak's one-time "update profile" page (that wizard stored no first
   or last name). Fill it in once; sign-in then works normally.

Rolling back to v1.7.0 always needs the backup: both the FreeCloud schema
and the Keycloak database have moved forward. Stop the stack, check out
`v1.7.0`, put back the saved `.secrets/` and `.env.prod`, restore both
databases from the backup, then `make prod-up`.

### Upgrade notes: secrets moved to files

Recent releases deliver every secret as a Docker secret file instead of a
plain environment value, so secrets stay out of `docker inspect`. If you
upgrade from a release that set any of these in `.env.prod` (or exported
them in the shell), move each value to `.secrets/secrets.env` as a
hand-added `KEY=value` line and re-run `make prod-secrets-init` — values
left in `.env.prod` are silently no longer read:

| Secret | Old location | New location (hand-added key) |
|---|---|---|
| `FLEET_API_TOKEN` | `.env.prod` | `.secrets/secrets.env` → backend `FLEET_API_TOKEN_FILE` |
| `SLACK_WEBHOOK_URL` | `.env.prod` | `.secrets/secrets.env` → backend `SLACK_WEBHOOK_URL_FILE` |
| `LDAP_BIND_PASSWORD` | `.env.prod` / shell env | `.secrets/secrets.env` → backend `LDAP_BIND_PASSWORD_FILE` |
| `GF_ADMIN_PASSWORD` | `.env.prod` | `.secrets/secrets.env` → Grafana `GF_SECURITY_ADMIN_PASSWORD__FILE` |

`FLEET_API_TOKEN` is the one that is required: left in `.env.prod`, the
backend refuses to start with `FLEET_API_TOKEN must be set`. `make prod-up`
stops early and names any of these still present in `.env.prod`.

`DEVICE_COOKIE_SECRET` already lived in `.secrets/secrets.env`; it now
reaches the backend via `DEVICE_COOKIE_SECRET_FILE` with no operator action
needed. All three backend secrets stay optional: an absent value mirrors as
an empty file, which keeps meaning "not configured". Grafana is the
exception — it refuses to start until `GF_ADMIN_PASSWORD` is set (see
[docs/OBSERVABILITY.md](OBSERVABILITY.md)).

Two more upgrade notes:

- `.secrets/secrets.env` lines must now match
  `^[A-Z_][A-Z0-9_]*=[A-Za-z0-9_./+=:@-]*$` (see "Rotating secrets" above).
  The next `make prod-secrets-init` validates the whole file and aborts with
  a clear error naming the offending key if a hand-added line falls outside
  the charset — fix the line and re-run. Nothing is rewritten on abort.
- `REDIS_PASSWORD` is new and auto-generated (see "Redis password" below):
  the first `make prod-up` after upgrading generates it and recreates the
  redis and backend containers against the new secret. The redis container
  also runs as its non-root `redis` user now — no action needed: the data
  volume inherits that ownership from the image.

### Redis password

`REDIS_PASSWORD` is auto-generated into `.secrets/secrets.env` like the
other generated secrets and mirrored one-per-file. Redis reads it from its
secret file at start (it never appears on a command line or in
`docker inspect`), the backend reads the same file via `REDIS_PASSWORD_FILE`
and injects it into its password-less `REDIS_URL` at config load, and the
redis healthcheck authenticates from the file. Rotate it like any generated
secret (see the rotation table above). The dev stacks (`localhost`, `sim`,
`e2e`) each define their own password-less Redis and are intentionally left
that way — only production authenticates.

## Troubleshooting

- **Backend exits immediately** with an `insecure configuration` error — a
  required secret is missing or an insecure default is set. The message lists
  every problem; fix `.env.prod`.
- **`/readyz` returns 503** — the body names the failing dependency (`database`
  or `keycloak`).
- **502 from offboard** — Keycloak could not disable the user (the account is not
  reliably locked); check Keycloak connectivity and retry.
- **Enrollment callback returns 401** — `FLEET_WEBHOOK_SECRET` mismatch between
  the backend and Fleet's webhook configuration.
- **Keycloak `:9000` health endpoint.** `KC_HEALTH_ENABLED=true` is baked into
  the image's `kc.sh build` in `docker/Dockerfile.keycloak` (a build-time
  option in Keycloak 26.8 — setting it only at runtime would make `kc.sh
  start` re-augment at boot). This used to crash `SmallRyeHealthProcessor` on
  the posture-check SPI fat jar's shaded `jakarta.json` copy; the jar now
  relocates those classes under `xyz.fisicaro.freecloud.shaded.*` (see the
  shade `<relocations>` in `keycloak-authenticator/pom.xml`). The compose
  healthcheck still probes the main `:8080` port (`GET /realms/master` over
  bash `/dev/tcp`, which the Keycloak image ships — unlike curl/wget);
  switching it to `:9000/health/ready` is future work.

## Scale note

As of v1.7 the backend is **multi-instance capable**: rate limiting is shared
via Redis, migrations run in a dedicated one-shot job under an advisory lock,
Keycloak bootstrap is advisory-lock-serialised, and background jobs (reconcile,
audit retention, snapshots) use Postgres advisory-lock leader election so
exactly one replica runs each. This is proven in CI by a two-replica e2e suite
behind a load balancer. Replicas must share the same Postgres and Redis. See
[docs/adr/0004-multi-instance-ha.md](adr/0004-multi-instance-ha.md) (supersedes
ADR 0003).

## Observability

The backend exposes `/metrics` for Prometheus scraping. An optional Prometheus +
Grafana stack is available as a Compose overlay:

```bash
# The secrets have to be in the shell environment — the production compose
# resolves the database DSN at parse time and fails fast without it.
scripts/load-secrets-env.sh .secrets/secrets.env -- docker compose \
  -f docker/docker-compose.prod.yml \
  -f docker/docker-compose.observability.yml \
  --env-file .env.prod up -d
```

See [docs/OBSERVABILITY.md](OBSERVABILITY.md) for metrics reference, dashboard,
and alert rules.

## Pinned image digests

Every base image in `docker/` is pinned to a digest, not just a tag:

```yaml
image: postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5  # postgres 18-alpine
```

The comment after the digest records the tag the digest belongs to, so the
line stays readable. The same convention is used in the Dockerfiles
(`FROM postgres:18-alpine@sha256:…`).

**Refreshing a digest** (after a version bump, or to pick up a rebuilt tag):

```bash
# Docker Hub
docker buildx imagetools inspect postgres:18-alpine --format '{{.Manifest.Digest}}'

# quay.io / gcr.io
docker buildx imagetools inspect quay.io/keycloak/keycloak:26.8 --format '{{.Manifest.Digest}}'
```

Or, without Docker:

```bash
TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/postgres:pull" \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['token'])")
curl -sI -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.docker.distribution.manifest.list.v2+json" \
  https://registry-1.docker.io/v2/library/postgres/manifests/18-alpine \
  | grep -i docker-content-digest
```

Replace the digest in the compose file / Dockerfile, keep the tag comment in
sync, and re-run `make prod-up`. For `docker/postgres/Dockerfile`, first run
`docker compose -f docker/docker-compose.prod.yml --env-file .env.prod build postgres`
with the secrets loaded: `make prod-up` does not rebuild an existing image.

The Postgres digest is pinned in several places (compose files, `verify.yml`,
`scripts/`); change them together. The Postgres 16 pin in
`scripts/rehearse-pg-upgrade.sh` stays: it is the version upgraded *from*.

The images in `backend/Dockerfile` and `frontend/Dockerfile` are pinned the
same way.

**Scheduled pin refresh.** A digest pin freezes a base image in time,
including its OS packages — a pin from six months ago silently misses six
months of CVE fixes. Refresh the pins on a schedule (monthly is a good
default; immediately when a base-image CVE lands): re-run the inspect
commands above for every pinned image, update any digest that moved,
redeploy to a staging stack first (`docker-compose.localhost.yml` plus the
e2e suite), then `make prod-pull` + `make prod-up`. A digest that changed
under an unchanged tag means the upstream rebuilt the image — read the
upstream release notes before rolling it out.

### Pinning release images by digest

The first-party images (`ghcr.io/fisifla/freecloud/{backend,frontend,keycloak}`)
float on the mutable `FREECLOUD_VERSION` tag by default: re-pulling the same
tag later can fetch a rebuilt image. To freeze exactly what you deploy, set
the optional digest-suffix variables in `.env.prod` alongside the version:

```bash
FREECLOUD_VERSION=1.8.0
FREECLOUD_BACKEND_DIGEST=@sha256:<digest of the backend image>
FREECLOUD_FRONTEND_DIGEST=@sha256:<digest of the frontend image>
FREECLOUD_KEYCLOAK_DIGEST=@sha256:<digest of the keycloak image>
```

Read each digest from the registry (no pull needed):

```bash
docker buildx imagetools inspect \
  ghcr.io/fisifla/freecloud/backend:1.8.0 --format '{{.Manifest.Digest}}'
docker buildx imagetools inspect \
  ghcr.io/fisifla/freecloud/frontend:1.8.0 --format '{{.Manifest.Digest}}'
docker buildx imagetools inspect \
  ghcr.io/fisifla/freecloud/keycloak:1.8.0 --format '{{.Manifest.Digest}}'
```

(If the GHCR packages are private, `docker login ghcr.io` first.) Then
`make prod-pull` + `make prod-up` as usual — the compose file resolves
`tag` + `digest-suffix` to the exact image, and fails loudly if the digest
does not exist. Leave the variables unset to keep plain tag behaviour.
Bump them together with `FREECLOUD_VERSION` on every upgrade, and clear all
three when rolling back to a version whose digests you did not record
(unset = tag behaviour, so the rollback still works).

## Outbound Provisioning

Per-app outbound provisioning lets FreeCloud push user create/update/deactivate
events to external systems when group membership or app assignment changes.

**Configure via the UI** at `/apps/{id}/provisioning`, or via the API:

```
PUT /api/v1/apps/{appId}/provisioning
```

**Supported connectors:**

| Connector | Status |
|---|---|
| Generic SCIM 2.0 | Fully functional — use this for real provisioning |
| Slack | Uses Slack SCIM with the saved bearer token |
| GitHub Org | Manages organization membership; use the organization field for the org name |

**Bearer token encryption:** connector tokens are encrypted at rest using
AES-256-GCM. Production installs generate `PROVISIONING_MASTER_KEY`
automatically into `.secrets/secrets.env`; custom deployments must provide a
base64-encoded 32-byte key:

```bash
openssl rand -base64 32   # generate the key
```

Add it to your secret store:

```
PROVISIONING_MASTER_KEY=<output of the command above>
```

In development / test mode only, a missing key falls back to base64 storage.
Production startup fails closed when the key is missing or malformed.

### Connector Verification

Every connector's exact request/response contract (methods, paths, headers,
bodies — including the offboard-deactivation path) is pinned by recorded-
fixture tests that run in the normal test suite:
`backend/internal/provisioning/{github,slack}_connector_contract_test.go`.
These assert against real GitHub REST API and Slack SCIM API shapes without
requiring any live credentials, and run in CI on every change.

**GitHub Org** is FreeCloud's own naming — it manages GitHub Organization
*membership* via GitHub's REST API
(`PUT`/`DELETE /orgs/{org}/memberships|members/{username}`), not GitHub's
separate Enterprise SCIM v2 API. This is intentional (org membership covers
the common "grant/revoke access to the org" use case without requiring a
GitHub Enterprise plan) — see the contract test file's header for details if
you're expecting SCIM semantics here.

**Optional live-tenant verification.** The recorded-fixture tests above prove
the connector code is correct against the documented API contract, but
they've never run against a real GitHub org or Slack workspace. To do that:

```bash
# GitHub — requires a PAT/App token with org:write + admin:org, and an
# existing GitHub account you control in the target org (membership invites
# an existing user; it can't create a GitHub account).
GITHUB_SCIM_TOKEN=ghp_xxx \
GITHUB_SCIM_ORG=my-test-org \
GITHUB_SCIM_TEST_USERNAME=my-disposable-test-account \
make verify-provisioning-live
```

Each target is skipped entirely (exit 0) when its env vars are absent, so
`make verify-provisioning-live` is safe to leave in CI with no credentials
configured — it just reports "SKIPPED" for both. `GITHUB_SCIM_BASE_URL`
overrides the API root for GitHub Enterprise Server (on-prem).

**Slack live verification stays parked.** It requires a paid Slack plan with
SCIM provisioning enabled — see
[Slack's SCIM API docs](https://docs.slack.dev/admins/scim-api/). If/when a
suitable workspace is available, set `SLACK_SCIM_TOKEN` +
`SLACK_SCIM_TEST_EMAIL` and the same `make verify-provisioning-live` target
exercises create → update → deactivate against it and cleans up.

## Reports

The `/reports` endpoint generates a point-in-time compliance and user-lifecycle
report in CSV or JSON format.

```
GET /api/v1/reports          # download the current report (requires PermExportAuditLogs)
```

The report includes per-user onboard date, device compliance status, last MFA
event, and current app assignments. Use it for audit evidence or periodic
executive summaries.

## Conditional Access — Conditions

Per-app access policies support three condition types in addition to device
posture:

| Condition | Field | Example |
|---|---|---|
| Time of day | `allowed_hours` | `{"start": "08:00", "end": "18:00", "tz": "Europe/Berlin"}` |
| Network / IP | `allowed_networks` | `["10.0.0.0/8", "203.0.113.0/24"]` |
| Geography | `allowed_countries` | `["DE", "AT"]` |

Conditions are evaluated at login by the Keycloak authenticator SPI. All
specified conditions must pass for access to be allowed. Omit a field to skip
that condition.

**Preview / dry-run** a policy change before applying it:

```
POST /api/v1/apps/{appId}/policy/preview
```

The request body is the same JSON as `PUT .../policy`. The response returns
`{"allow": true/false, "reasons": [...]}` for a synthetic evaluation, without
modifying the stored policy.

### GeoIP (MaxMind GeoLite2)

The `Geography` condition above is **fail-closed by default**: FreeCloud ships
with a no-op GeoIP lookup that always reports "unknown", so any policy with a
non-empty `geoCountryAllowlist` denies every request until you supply a real
GeoIP database.

To enable live geo resolution:

1. **Get a GeoLite2 database.** Create a free MaxMind account and generate a
   license key at <https://www.maxmind.com/en/geolite2/signup>, then download
   `GeoLite2-Country.mmdb` (or `GeoLite2-City.mmdb` — both work; City is
   larger and includes extra fields FreeCloud doesn't use) via MaxMind's
   `geoipupdate` tool or the direct download link in your account console.
   FreeCloud does **not** auto-download this for you — MaxMind's license
   terms require you to accept them and use your own credentials.
2. **Place the file** on a volume the backend container can read, e.g.
   `/etc/freecloud/GeoLite2-Country.mmdb`.
3. **Set `GEOIP_MMDB_PATH`** to that path in `.env.prod` (or the container's
   environment) and mount the directory into the `backend` service in
   `docker-compose.prod.yml`.
4. Restart the backend. On startup it loads the file and wires it in; if the
   path is set but the file is missing, unreadable, or not a valid MaxMind DB,
   **the backend refuses to start** (fail closed) rather than boot with a geo
   gate that silently denies everyone.
5. **Keep it updated.** GeoLite2 databases are rebuilt roughly weekly; stale
   data degrades accuracy but never becomes unsafe (the lookup either
   resolves correctly or falls back to unknown/deny). Re-download
   periodically (MaxMind's `geoipupdate` can automate this) and restart the
   backend, or bind-mount a path that a host-side cron job refreshes in place.

If `GEOIP_MMDB_PATH` is unset, geography conditions keep failing closed and
every other condition type (time window, network/IP) is unaffected.

### Reverse Proxy Requirements (SPI Client-IP Forwarding)

The Keycloak authenticator SPI (`keycloak-authenticator/`) forwards the
resolved client IP to `access/evaluate` for the Network and Geography
conditions above. By default it uses the direct TCP peer address of whoever
connects to Keycloak. If Keycloak sits behind a reverse proxy or load
balancer (the normal production topology — Caddy, nginx, an ALB, etc.), that
peer address is always the proxy's own address, not the real end-user IP, so
network/geo conditions would evaluate against the wrong IP.

To fix this, set `TRUST_PROXY=true` on the Keycloak container/pod. When
enabled, the SPI reads `X-Forwarded-For` and uses the **rightmost** entry —
not the leftmost. Reverse proxies conventionally *append* the connecting
peer's address to any existing `X-Forwarded-For` value rather than replacing
it (nginx's `$proxy_add_x_forwarded_for`, Caddy's default `reverse_proxy`
behavior, and equivalents on managed load balancers all do this). That means:

```
X-Forwarded-For: <anything-the-client-sent>, <your-proxy's-real-peer-address>
```

Only the rightmost hop is guaranteed to have been set by infrastructure you
control — everything to its left is attacker-controlled input carried
through unmodified. Taking the leftmost entry (a common mistake) lets anyone
who can reach the proxy directly forge an arbitrary "client IP" and bypass
network/geo conditions.

**This only works if there is exactly one reverse-proxy hop and it is the
only path to Keycloak.** `TRUST_PROXY=true` is a blanket setting — it doesn't
distinguish "this request came through my proxy" from "this request hit
Keycloak directly." If Keycloak's port is *also* reachable directly (bypassing
the proxy) while `TRUST_PROXY=true` is set, an attacker with direct access can
send a single forged `X-Forwarded-For` value that becomes the (only, hence
rightmost) hop and is trusted outright. **You must firewall/network-isolate
Keycloak so the reverse proxy is the only thing that can reach it** — never
expose Keycloak's port directly to the same network the proxy is meant to
gate access from.

Configuration checklist:

1. Deploy exactly one reverse proxy in front of Keycloak.
2. Ensure Keycloak is not reachable on any network path that bypasses that proxy.
3. Set `TRUST_PROXY=true` in the Keycloak container's environment.
4. Confirm your proxy is configured to forward (append to) `X-Forwarded-For`
   — this is the default for Caddy's `reverse_proxy` and nginx's
   `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`.

If `TRUST_PROXY` is unset or `false` (the default), `X-Forwarded-For` is
never read at all, and network/geo conditions evaluate the direct connection
IP — safe by default, but requires no proxy in front of Keycloak for those
conditions to see the real client IP.

**Production topology requirement.** In `docker/docker-compose.prod.yml` the
Keycloak service sets `TRUST_PROXY=true` and has **no `ports:` mapping**:
Caddy is the only path to Keycloak, which is what makes trusting the
rightmost `X-Forwarded-For` hop sound. Never publish Keycloak's port to the
host or to any network the proxy is meant to gate — the moment a client can
reach Keycloak directly, a single forged `X-Forwarded-For` value becomes the
trusted client IP and network/geo conditions can be bypassed. The same
applies to custom deployments: whenever `TRUST_PROXY=true`, the reverse
proxy must be the sole route to Keycloak.

## Provisioning Dry-Run and Reconcile

**Dry-run** previews what a full provisioning push would do without sending any
requests to the downstream connector:

```
POST /api/v1/apps/{appId}/provisioning/dry-run
```

The response lists which users would be created, updated, or deactivated.
Run this after changing connector configuration to verify the expected delta
before committing.

**Reconcile-all** forces a re-sync of every user currently assigned to the app
against the downstream connector:

```
POST /api/v1/apps/{appId}/provisioning/reconcile-all
```

Use reconcile-all after a connector outage, after bulk-importing users, or when
the downstream system has drifted from FreeCloud's records. The operation is
idempotent — running it twice produces the same result.

## Recurring Access Reviews

Review schedules let you automate the creation of access-review campaigns on a
fixed cadence (e.g. quarterly).

**Create a schedule:**

```
POST /api/v1/review-schedules
{
  "name": "Quarterly app review",
  "cadence": "quarterly",
  "scope": "all-apps",
  "reviewer_role": "helpdesk"
}
```

**List / update / delete:**

```
GET    /api/v1/review-schedules
PATCH  /api/v1/review-schedules/{id}
DELETE /api/v1/review-schedules/{id}
```

All schedule endpoints require `PermManageCampaigns` (super-admin role).

**Export a completed campaign** (CSV / JSON):

```
GET /api/v1/campaigns/{id}/export
```

Requires `PermReviewCampaigns`. The export includes every item decision,
reviewer ID, and timestamp — suitable for audit evidence.

## Directory Federation (LDAP / Active Directory)

FreeCloud can federate with an existing LDAP directory or Active Directory,
importing users and groups via Keycloak's built-in LDAP provider.

**Configure via the UI** at Settings → Directory Federation, or via the API:

```
POST /api/v1/federation/sources
```

**Prerequisites:**

1. A running Keycloak instance (already required for the core stack).
2. `LDAP_BIND_PASSWORD` set as a hand-added key in `.secrets/secrets.env`
   (then `make prod-secrets-init` + `make prod-up`) before creating any
   federation source — the backend reads it via `LDAP_BIND_PASSWORD_FILE`
   and passes it to Keycloak when it creates the federation component.
   Omitting it will cause the creation call to fail with `400 Bad Request`.

**How it works:** the backend stores the federation source config in its own DB
and creates a matching Keycloak LDAP federation component. Keycloak handles the
actual LDAP connection, credential binding, and attribute mapping.

**Trigger a sync** from the UI (Settings → Directory Federation → Sync Now), or
via the API:

```
POST /api/v1/federation/sources/{id}/sync
```

Sync is manual — there is no automatic periodic sync in v1.4. Schedule it
externally (e.g. a cron job calling the API endpoint with a valid API token) if
continuous sync is required.
