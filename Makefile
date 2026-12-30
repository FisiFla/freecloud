.PHONY: dev-up dev-down db-migrate kc-build build-backend build-frontend clean verify verify-go verify-frontend verify-secrets verify-db verify-all test-db test-integration prod-build prod-pull prod-up prod-down prod-backup localhost-up localhost-down prod-secrets-init verify-provisioning-live

# Host uid/gid of the operator running make. Exported so the secret generator
# (docker/init-secrets/generate.sh) can create .secrets/* owned by that user
# instead of by root — otherwise the 0600 secrets file is unreadable by the
# operator on a Linux host and `make prod-up` aborts with "Permission denied".
export FREECLOUD_UID := $(shell id -u)
export FREECLOUD_GID := $(shell id -g)

dev-up:
	docker compose -f docker/docker-compose.yml up -d
	@echo "Waiting for services..."
	@sleep 5
	@echo "Running migrations..."
	cd backend && go run ./cmd/server migrate

dev-down:
	docker compose -f docker/docker-compose.yml down

db-migrate:
	cd backend && go run ./cmd/server migrate

# A2 (FCEX3-6): Build the custom Keycloak image with the posture-check SPI.
# Requires Docker. Runs the multi-stage docker/Dockerfile.keycloak build.
# Only needed when keycloak-authenticator/ changes — not on every Go/TS change.
kc-build:
	docker compose -f docker/docker-compose.yml build keycloak

test-integration:
	cd backend && go test ./internal/handlers/ -v -run Integration

# A4 — OPTIONAL live verification of outbound provisioning connectors against
# a real GitHub org / Slack workspace. Skips each target entirely when its
# credentials are absent (safe to run unattended). See
# backend/cmd/verify-provisioning/main.go for the required env vars
# (GITHUB_SCIM_TOKEN + GITHUB_SCIM_ORG + GITHUB_SCIM_TEST_USERNAME;
# SLACK_SCIM_TOKEN + SLACK_SCIM_TEST_EMAIL — Slack stays parked, needs a paid
# plan with SCIM enabled).
verify-provisioning-live:
	cd backend && go run ./cmd/verify-provisioning

build-backend:
	cd backend && go build -o ../bin/freecloud-server ./cmd/server

build-frontend:
	cd frontend && npm ci && npm run build

# Production stack (docker/docker-compose.prod.yml). Requires a populated
# .env.prod (copy from .env.prod.example). The backend serves on the internal
# network; Caddy terminates TLS for the public hostnames.
prod-build:
	docker compose -f docker/docker-compose.prod.yml --env-file .env.prod build

# Pull the pinned release images for FREECLOUD_VERSION (from .env.prod)
# instead of compiling on the host. Like prod-up it loads the generated
# secrets first, so compose can interpolate POSTGRES_PASSWORD when parsing.
# The loader exports KEY=value lines literally — the file is never sourced,
# so a tampered value cannot execute as shell.
prod-pull: prod-secrets-init
	@scripts/load-secrets-env.sh .secrets/secrets.env -- \
		docker compose -f docker/docker-compose.prod.yml --env-file .env.prod pull backend frontend keycloak migrate

# C3: prod-up generates secrets (if not yet present) then loads them into the
# shell so compose can interpolate POSTGRES_PASSWORD / KC_ADMIN_PASSWORD into
# URL strings in docker-compose.prod.yml. Never `set -a && . file` here: see
# scripts/load-secrets-env.sh.
# Deliberately NO --build: the app images are the pinned release images
# (FREECLOUD_VERSION, see prod-pull), and --build would silently rebuild from
# local source and retag over them, defeating pinning/rollback. Compose still
# builds any image that is missing locally (e.g. freecloud-postgres:18-local on
# first deploy); to deploy from source instead, run `make prod-build` first.
prod-up: prod-secrets-init
	@if grep -Eq '^(SLACK_WEBHOOK_URL|LDAP_BIND_PASSWORD|GF_ADMIN_PASSWORD|DEVICE_COOKIE_SECRET|FLEET_API_TOKEN)=.+' .env.prod; then \
		echo "ERROR: .env.prod still sets a secret that is now read only from .secrets/secrets.env:" >&2; \
		grep -Eo '^(SLACK_WEBHOOK_URL|LDAP_BIND_PASSWORD|GF_ADMIN_PASSWORD|DEVICE_COOKIE_SECRET|FLEET_API_TOKEN)=' .env.prod >&2; \
		echo "Move it to .secrets/secrets.env and delete the line (docs/DEPLOYMENT.md, Upgrades)." >&2; \
		exit 1; \
	fi
	@scripts/load-secrets-env.sh .secrets/secrets.env -- \
		docker compose -f docker/docker-compose.prod.yml --env-file .env.prod up -d

prod-down:
	docker compose -f docker/docker-compose.prod.yml --env-file .env.prod down

# Full backup bundle: PostgreSQL cluster dump (via the prod compose postgres
# service, which must be up) + .secrets/ + manifest. See
# docs/BACKUP_RESTORE.md. BACKUP_PASSPHRASE / BACKUP_RETENTION_DAYS in the
# environment are passed through to scripts/backup-bundle.sh. The bundle is
# encrypted; without BACKUP_PASSPHRASE the script aborts unless BACKUP_ARGS
# carries --allow-plaintext (drills/tests only, never production).
BACKUP_DIR ?= ./backups
BACKUP_ARGS ?=

prod-backup:
	scripts/backup-bundle.sh --compose $(BACKUP_DIR) $(BACKUP_ARGS)

# C1/C2 — All-in-one localhost stack (no TLS, no required env).
# Generates secrets on first boot, then starts all services.
# Open http://localhost:3000 when up.
# CI pre-builds the images (layer-cached) and passes LOCALHOST_BUILD=--no-build
# so a missing image fails instead of being silently rebuilt.
LOCALHOST_BUILD ?= --build
localhost-up:
	@mkdir -p .secrets
	docker compose -f docker/docker-compose.localhost.yml run --rm secrets-init
	docker compose -f docker/docker-compose.localhost.yml up $(LOCALHOST_BUILD) -d

localhost-down:
	docker compose -f docker/docker-compose.localhost.yml down

# C1/C3 — Generate production secrets (first-boot only, idempotent).
# Run before `make prod-up` if you want to generate secrets ahead of time.
# The generator runs as the host user so the 0600 files it writes stay
# readable by the operator (dockerd would otherwise create them as root).
prod-secrets-init:
	@mkdir -p .secrets
	docker run --rm \
		--user "$(FREECLOUD_UID):$(FREECLOUD_GID)" \
		-v "$$(pwd)/.secrets:/run/freecloud" \
		-v "$$(pwd)/docker/init-secrets/generate.sh:/generate.sh:ro" \
		busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 /bin/sh /generate.sh

clean:
	rm -rf bin/
	docker compose -f docker/docker-compose.yml down -v

# Fast no-live gate: vet, unit tests, frontend type-check + build.
# verify is the sum of these parts; CI runs verify-secrets, verify-go and
# verify-frontend as parallel jobs (.github/workflows/verify.yml).
verify: verify-secrets verify-go verify-frontend
	@echo "==> All checks passed."

verify-go:
	@echo "==> Go vet + test..."
	cd backend && go vet ./... && go test ./...

verify-frontend:
	@echo "==> Frontend type-check + build..."
	cd frontend && npm ci --no-audit --no-fund --include=dev && npm run verify

verify-secrets:
	@echo "==> Production secret generator..."
	@tmp="$$(mktemp -d)"; \
		trap 'rm -rf "$$tmp"' EXIT; \
		SECRETS_FILE="$$tmp/secrets.env" SECRETS_DIR="$$tmp/files" sh docker/init-secrets/generate.sh >/dev/null; \
		for key in POSTGRES_PASSWORD KC_ADMIN_PASSWORD AUTH_SECRET SCIM_BEARER_TOKEN SETUP_TOKEN ACCESS_EVAL_TOKEN FLEET_WEBHOOK_SECRET PROVISIONING_MASTER_KEY; do \
			value=$$(sed -n "s/^$$key=//p" "$$tmp/secrets.env" | head -n 1); \
			if [ -z "$$value" ]; then \
				echo "missing or empty $$key in generated secrets.env"; \
				exit 1; \
			fi; \
			lower=$$(printf '%s' "$$key" | tr '[:upper:]' '[:lower:]'); \
			if [ ! -s "$$tmp/files/$$lower" ]; then \
				echo "missing per-key secret file files/$$lower"; \
				exit 1; \
			fi; \
		done; \
		cp "$$tmp/secrets.env" "$$tmp/snapshot"; \
		SECRETS_FILE="$$tmp/secrets.env" SECRETS_DIR="$$tmp/files" sh docker/init-secrets/generate.sh >/dev/null; \
		if ! cmp -s "$$tmp/snapshot" "$$tmp/secrets.env"; then \
			echo "secret generator is not idempotent: a re-run changed secrets.env"; \
			exit 1; \
		fi; \
		if [ ! -f "$$tmp/files/slack_alert_webhook_url" ]; then \
			echo "missing per-key secret file files/slack_alert_webhook_url (Alertmanager Docker secret must always exist, empty when unset)"; \
			exit 1; \
		fi; \
		echo 'SLACK_ALERT_WEBHOOK_URL=https://hooks.slack.com/services/TEST/TEST/TEST' >> "$$tmp/secrets.env"; \
		SECRETS_FILE="$$tmp/secrets.env" SECRETS_DIR="$$tmp/files" sh docker/init-secrets/generate.sh >/dev/null; \
		if [ "$$(cat "$$tmp/files/slack_alert_webhook_url")" != "https://hooks.slack.com/services/TEST/TEST/TEST" ]; then \
			echo "files/slack_alert_webhook_url does not mirror hand-added SLACK_ALERT_WEBHOOK_URL after re-run"; \
			exit 1; \
		fi; \
		if [ ! -f "$$tmp/files/fleet_api_token" ]; then \
			echo "missing per-key secret file files/fleet_api_token (FLEET_API_TOKEN Docker secret must always exist, empty when unset)"; \
			exit 1; \
		fi; \
		echo 'FLEET_API_TOKEN=fleet-test-token-123' >> "$$tmp/secrets.env"; \
		SECRETS_FILE="$$tmp/secrets.env" SECRETS_DIR="$$tmp/files" sh docker/init-secrets/generate.sh >/dev/null; \
		if [ "$$(cat "$$tmp/files/fleet_api_token")" != "fleet-test-token-123" ]; then \
			echo "files/fleet_api_token does not mirror hand-added FLEET_API_TOKEN after re-run"; \
			exit 1; \
		fi

# DB-backed integration tests against TEST_DATABASE_URL (or a spun-up Postgres).
# These are NOT part of the fast `verify` gate.
# NOTE: every shell variable reference in a Make recipe must use $$ (Make
# consumes a single $ as its own variable syntax). Omitting the second $
# silently rewrites the variable name and causes the test suite to skip.
test-db:
	@if [ -z "$$TEST_DATABASE_URL" ]; then \
		echo "TEST_DATABASE_URL not set. Checking for Docker..."; \
		if ! command -v docker >/dev/null 2>&1; then \
			echo ""; \
			echo "ERROR: Docker is not installed and TEST_DATABASE_URL is not set."; \
			echo "       Either install Docker, or run against an existing Postgres:"; \
			echo "         TEST_DATABASE_URL=postgres://user:pass@host:5432/dbname?sslmode=disable make test-db"; \
			echo ""; \
			exit 1; \
		fi; \
		echo "Starting an ephemeral Postgres 18 via docker..."; \
		if ! docker run --rm -d --name freecloud-test-pg \
			-e POSTGRES_USER=freecloud \
			-e POSTGRES_PASSWORD=freecloud \
			-e POSTGRES_DB=freecloud_test \
			-p 127.0.0.1:55432:5432 \
			postgres:18-alpine >/dev/null; then \
			echo "ERROR: failed to start the Postgres container. Is the Docker daemon running?"; \
			exit 1; \
		fi; \
		if ! command -v pg_isready >/dev/null 2>&1; then \
			echo "pg_isready not found; falling back to a fixed 5s wait for Postgres..."; \
			sleep 5; \
		else \
			echo "Waiting for Postgres to accept connections..."; \
			for i in 1 2 3 4 5 6 7 8 9 10; do \
				pg_isready -h localhost -p 55432 -U freecloud >/dev/null 2>&1 && break; \
				sleep 1; \
			done; \
		fi; \
		trap 'docker stop freecloud-test-pg >/dev/null 2>&1 || true' EXIT; \
		cd backend && TEST_DATABASE_URL="postgres://freecloud:freecloud@localhost:55432/freecloud_test?sslmode=disable" \
			go test -tags=integration -race -p 1 ./internal/db/ ./internal/handlers/ ./internal/leader/ -v; \
		ret=$$?; \
		docker stop freecloud-test-pg >/dev/null 2>&1 || true; \
		exit $$ret; \
	else \
		echo "Using TEST_DATABASE_URL from environment."; \
		cd backend && TEST_DATABASE_URL="$$TEST_DATABASE_URL" \
			go test -tags=integration -race -p 1 ./internal/db/ ./internal/handlers/ ./internal/leader/ -v; \
	fi

# DB gate: fast verify + the DB integration tests.
verify-db: verify test-db
	@echo "==> DB-backed checks passed."

# Everything: fast verify + DB integration tests + race across all packages.
verify-all: verify-db
	@echo "==> Go race tests (all packages)..."
	cd backend && go test -race ./...
	@echo "==> All checks (fast + DB + race) passed."
