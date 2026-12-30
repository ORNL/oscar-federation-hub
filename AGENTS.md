# AI Agent & Maintainer Invariant Guide — `ORNL/oscar-federation-hub`

This repository provides the self-hosted **Zero-Trust Network Access (ZTNA)**, **Centralized Authentik OIDC/Passkey SSO**, and **Hub Control Center** stack for federated [`ORNL/oscar`](https://github.com/ORNL/oscar) (`4.0.0+`) deployments.

Both human maintainers and AI coding agents **must** preserve every architectural, security, and upgrade-safety invariant below before modifying `oscar-hub.sh`, `compose.yaml`, `console/`, `templates/`, or `blueprints/`.

> **Default Branch:** `main`. Pin all container tags in [`versions.env`](versions.env) — never introduce floating `:latest` tags.

---

## 1. Zero-Trust Topology & Container Isolation Invariants

### 1.1 Pure Docker Compose Stack & 5-Network Segmentation
- **7 core containers (+1 opt-in profile container) (`compose.yaml`):** `headscale`, `hub-tailscale` (userspace WireGuard SOCKS5 gateway on `:1055`, UID `10002`), `authentik-postgres`, `authentik-server`, `authentik-worker`, `hub-console` (Python Control Center, UID `10003`), `caddy` (automatic ACME HTTP-01 HTTPS + forward-auth + reverse proxy), and the optional zero-dependency Go `FROM scratch` `academy-router` sidecar (`profiles: ["academy-pool"]`, UID `10004`, activated automatically via `COMPOSE_PROFILES=academy-pool` ONLY when `>= 2` OSCAR Academy pool nodes are configured). Zero Kubernetes, zero Envoy, zero Redis.
- **5 segmented least-privilege Docker networks:** `caddy_edge_net`, `authentik_db_net` (`internal: true`), `console_net`, `headscale_net`, and `tunnel_net`. Never collapse these back into a flat network — only `caddy` (and optional `academy-router` on `tunnel_net` only) may reach `hub-tailscale:1055`, only `caddy` may reach `headscale:8080`, `hub-console` stays strictly on `console_net`, and only Authentik containers may reach `authentik-postgres:5432`. Never add `academy-router` to `caddy.depends_on`.
- **Strict Hub-and-Spoke Headscale ACL (`templates/headscale-acl.hujson.tmpl`):** Permit *only* `tag:oscar-hub-gateway` to dial `tag:oscar-site` on ports `443` (live OSCAR) and `18444` (Practice Sandbox proxy) and `tag:oscar-academy` on port `18445` (OSCAR Academy). Operational sites and Academy hosts must never reach each other or the Hub control plane.

### 1.2 Zero `docker.sock` & Hardened Host-Agent Boundary (`#15`, `#17`)
- **Zero `/var/run/docker.sock` inside any container.** Every service runs with `cap_drop: ALL` and `no-new-privileges: true`; `headscale`, `hub-tailscale`, `authentik-postgres`, `hub-console`, and `caddy` run `read_only: true` (only `caddy` adds `NET_BIND_SERVICE` and `authentik-postgres` adds minimal init caps).
- Privileged day-2 host actions from `hub-console` execute exclusively through the strictly allowlisted host systemd agent (`oscar-hub-agent`) using validated `jobId` tokens, `O_NOFOLLOW`/`O_DIRECTORY` `dir_fd` operations, root-only `0700` staging (`fchmod`/`fchown`/`renameat`), and non-writable `state/console/meta` (`root:10003`).
- `HUB_CONSOLE_INTERNAL_SECRET` must always fail closed (Compose `:?` + HTTP `503` if empty). `hub-console` rejects `GET`/`DELETE` request bodies and `Transfer-Encoding`, enforces bounded threading/timeouts, and restricts Hub Control Center administration strictly to `authentik Admins` (`#13`).
- Preserve `python3 -c` (never `python3 - <<'PY'`) in `safe_atomic_write_console_file()` so piped/redirected payloads are never truncated to 0 bytes (`#17`), and keep `/api/hub/admin/status` reading per-site secrets (`cfg.site_tunnel_secrets()`).

### 1.3 Security Hardening Invariants (`#15`)
- **Mandatory per-site tunnel secrets (`H-16`):** Every site uses its own `state/secrets/site-tunnel-secrets/<slug>.txt` rendered to root-only `0600` `/etc/caddy/site-secrets/<slug>.caddy`. Never reintroduce a legacy shared global tunnel secret fallback.
- **Zero cross-subdomain credentialed CORS (`H-14`):** Never emit `Access-Control-Allow-Credentials: true` or reflect arbitrary browser origins across sites, sandboxes, or Academy. Keep Bearer-only federation CORS strictly isolated from `*-sandbox` and control-plane hosts.
- **Strict path-differential & federation-token gating (`H-15`):** Reject `;`, `..`, `%2e`, `%2f`, `%3b`, `%5c` path differentials before `@federation_bearer`, require `>=16`-char `oscar_fed_` tokens, and strip Cookies and identity headers on machine-federation paths.
- **Role-group enforcement & Passkey UV:** Keep `policy-oscar-require-role-group` bound on both OIDC (`app-oscar-federation`) and forward-auth, exclude `*-sandbox` and reserved slugs from OIDC `redirect_uris`, enforce WebAuthn `user_verification: required`, and support optional scoped `state/secrets/console-authentik-api-token.txt`.
- **Encrypted atomic backups & safe restore (`C-8`, `H-13`):** Encrypt backups with AES-256-CBC (PBKDF2 600,000 iterations) using root-only `state/secrets/hub-backup-key.txt` (never mounted into `hub-console`). Always exclude container-writable `./console` from backups, stop `hub-console` and `caddy` before restore, pre-validate every tar member, and extract safely with `O_NOFOLLOW`.
- **Zero secrets in `argv` & scoped node deletion (`H-17`, `H-18`):** Never pass secrets on command-line arguments; keep reserved slugs (`auth`, `vpn`, `academy`, etc.) blocked across CLI and Console; restrict Headscale deletion strictly to matching `tag:oscar-site`/`oscar-sites` or `tag:oscar-academy`/`oscar-academy` nodes.

### 1.4 Per-Site Testing / Maintenance Mode (`#14`)
- Managed via `oscar-hub.sh maintenance on|off|status <slug> [--reason "..."] [--allow-users "u1,u2"]`, `POST /api/hub/admin/sites/<slug>/maintenance`, and the allowlisted `set-maintenance` host-agent job, persisting `MAINTENANCE_MODE`, `MAINTENANCE_REASON`, and `MAINTENANCE_ALLOW_USERS` in `state/sites/<slug>.env` (and Academy metadata when targeting `academy`).
- Caddy serves HTTP `503` HTML (`Retry-After: 300`, 30 s auto-refresh) and `503` JSON API responses to standard users and machine-federation callers while allowing `authentik Admins` and explicitly allowlisted usernames to bypass cleanly.

### 1.5 Multi-Tenant OSCAR Academy Routing, Multi-Node Pool & Control Center (`#18`, `ORNL/oscar#187`)
- Managed via `oscar-hub.sh add-academy|academy-status|remove-academy` plus multi-node pool commands `academy-node-add|academy-node-remove|academy-list` (`templates/caddy-academy.caddy.tmpl`, `state/academy.json` v1/v2 backward-compatible schema), supporting WireGuard (`tag:oscar-academy` -> `:18445` only) or `--local-upstream` routing.
- Single-node deployments route directly from Caddy to the Academy upstream with zero extra containers (`COMPOSE_PROFILES=` empty). Adding a 2nd+ node (`academy-node-add`) activates `academy-router` (`academy-router/`, pure Go stdlib, zero external `require`s, `FROM scratch`, `UID 10004`) over `tunnel_net`, authenticated fail-closed by `X-Hub-Academy-Router-Secret` (stripped upstream and never mirrored into `state/console/secrets/`) with HMAC-SHA256 user-bound sticky cookies (`OSCAR_ACADEMY_NODE`, stripped upstream), 5 s parallel `/_academy/api/pool` polling, 15 s concurrent-login burst credit, cookieless active-session recovery, and zero-downtime draining.
- Authenticates strictly via Caddy + Authentik `forward_auth` + dedicated per-node 32-byte `X-Oscar-Academy-Secret` headers — completely isolated from operational sites, site tunnel secrets, and OIDC callbacks.
- Reserve `academy` and `academy-router` slugs across CLI, Console, and `--local-upstream` SSRF checks. Keep `L-10` redaction strict: non-Hub-Admins receive only aggregated zero-PII seat/node counts (`activeSessions`, `effectiveMaxSessions`, `waitingCount`, `draining`, `totalNodes`, `healthyNodes`, `drainingNodes`), never per-node `nodeName`, `wireguardIp`, `localUpstream`, or `nodes[]`. Hide the Academy portal/Control Center launch card automatically when Academy is disabled and clean up all routes, secrets, router state, metadata, and WireGuard peers on `remove-academy`.

### 1.6 Caddyfile Validation & Breaking-Change Upgrade Guards (`#16`)
- Always validate rendered Caddy configurations before reload or container recreation. During `oscar-hub.sh upgrade`, validate against the **updated** Compose mounts (`run_compose run --rm --no-deps -T --entrypoint caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile`) before recreating `caddy` (`#16`) — never validate solely inside a stale running container missing new mounts.
- Preserve all four upgrade safety guards: tested `versions.env` pins only, PostgreSQL major-version jump block, Authentik sequential-minor & downgrade block, and `root:root` repo ownership + cryptographic git signature verification (`--allow-unsigned` break-glass CLI flag only) paired with automatic pre-upgrade backup and rollback on healthcheck failure.

### 1.7 Repository Sanitization
- **Never** commit real Hub domains, internal hostnames, Tailscale/tailnet FQDNs, private RFC 1918 IP addresses, credentials, tokens, or private keys anywhere in code, templates, docs, or tests.
- Use RFC 5737 documentation IPs (e.g., `198.51.100.25`) and `*.example.org` placeholders exclusively. `.github/workflows/ci.yml` enforces an automated hygiene check on every PR and push.

---

## 2. Local Verification & CI Commands

Run all four checks locally before opening or updating a pull request (matching [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
# 1. ShellCheck static analysis
shellcheck oscar-hub.sh tests/test-oscar-hub.sh

# 2. Zero-dependency Go academy-router race tests, vet, and scratch image build
(cd academy-router && go test -race -v -count=1 ./... && go vet ./...)
docker build -t oscar-hub-academy-router:local ./academy-router

# 3. Full Federation Hub contract, security, Academy pool, maintenance & Python console unit suite
bash tests/test-oscar-hub.sh

# 4. Direct Python Control Center & breaking-change guard tests (also invoked by step 3)
python3 -m unittest discover -s tests -p 'test_*.py' -v
```
