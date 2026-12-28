# Quickstart

Get FreeCloud running locally in under 5 minutes.

## Prerequisites

- Make and Docker 24+ with the Compose plugin (`docker compose version`)
- Go 1.27+ and Node.js 26+ (only needed if you run the backend/frontend **outside** Docker)

## 1. Clone

```bash
git clone https://github.com/FisiFla/freecloud.git
cd freecloud
```

## 2. Start the all-in-one stack

```bash
make localhost-up
```

This single command:

- Generates all secrets automatically on first boot (no manual env setup).
- Starts Postgres, Redis, Keycloak and the FleetDM mock. The migration job runs before the backend starts.
- The backend self-bootstraps the Keycloak realm on startup — no `make kc-setup` or
  manual client-secret steps required.

The stack runs in the background. Use
`docker compose -f docker/docker-compose.localhost.yml logs -f migrate backend`
to watch for `migrate: complete`, then `server starting`.

## 3. Open the setup wizard

Open [http://localhost:3000](http://localhost:3000).

If this is a fresh database you will be redirected to `/setup` automatically.
Fill in your first and last name, admin email, a strong password, and an
organisation name, leave the setup token blank on this local stack and click **Set up FreeCloud**. That is the only manual step.

If you are returning to an existing database (already provisioned), the wizard
is skipped and you land on the login page.

## 4. Sign in

Use the admin credentials you just created. After sign-in you land on the
FreeCloud dashboard.

## Ports at a glance

| Service | URL |
|---|---|
| Frontend (dashboard) | http://localhost:3000 |
| Backend API | http://localhost:8080 |
| Keycloak admin console | http://localhost:8081 |
| FleetDM mock | http://localhost:8082 |

## How secrets work

On first boot, `make localhost-up` runs `secrets-init` before Compose creates
the application containers. It generates `.secrets/secrets.env` and preserves
existing values on subsequent runs. The local stack uses fixed credentials
for its internal database and Keycloak administrator and binds published ports
to loopback. Keep the generated secrets with your backups. Replacing the
provisioning master key can prevent access to stored integration credentials.

## Configuring Fleet, SMTP, and Identity Providers

Use **Settings** for these integrations:

- **Settings → Fleet** — Fleet API URL and token.
- **Settings → SMTP** — outbound email (notifications, invites).
- **Settings → Identity Providers** — add OIDC/SAML federation sources (Google
  Workspace, Azure AD, Okta, …).

The localhost stack supplies defaults for the mock Fleet service. See the [deployment guide](DEPLOYMENT.md) for production environment variables.

## Running the test suite

```bash
make verify        # fast gate: go vet + unit tests + frontend typecheck, tests and build
make verify-db     # + DB integration tests (starts an ephemeral Postgres)
make verify-all    # + go test -race across all packages
```

## Troubleshooting

**Keycloak never becomes healthy / backend keeps retrying**

Keycloak takes 30–60 s on first boot. The backend retries the admin login
automatically — just wait. If it still does not come up after 3 min, check
`docker compose -f docker/docker-compose.localhost.yml logs keycloak`.

**`localhost:3000` is stuck on a loading spinner**

The frontend requires `AUTH_SECRET` from `.secrets/secrets.env`. Check the
`secrets-init` logs and run `make localhost-up` to fill missing values. If an
earlier startup created the frontend container without its environment,
recreate just that service with
`docker compose -f docker/docker-compose.localhost.yml up -d --force-recreate frontend`.
Keep the existing volumes and secret files.

**Port conflict (3000, 8080, 8081, 8082)**

Edit `docker/docker-compose.localhost.yml` to remap the host ports, or stop the
conflicting service.

**`setup/status` returns `provisioned: false` unexpectedly**

Keycloak bootstrap and first-admin setup are separate. A fresh database
reports `provisioned: false` until an administrator exists. Complete the
wizard at [localhost:3000/setup](http://localhost:3000/setup). If you already
had an administrator, check the selected database and backend logs before
running setup again.

## Next steps

- [docs/ARCHITECTURE.md](ARCHITECTURE.md) — system design and data flows.
- [docs/API.md](API.md) — full API and environment variable reference.
- [docs/DEPLOYMENT.md](DEPLOYMENT.md) — production deployment with TLS.
- [CONTRIBUTING.md](../CONTRIBUTING.md) — how to open a PR.
