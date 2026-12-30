# OSCAR Federation Hub

> [!IMPORTANT]
> **Active Development Notice:** This repository is part of [ORNL/oscar](https://github.com/ORNL/oscar), an open-source research and development project from Oak Ridge National Laboratory (ORNL) that is **still under active development**. Features, APIs, workflows, and configuration defaults may evolve between releases; please evaluate releases in a non-operational test environment before field use and report issues via [ORNL/oscar Issues](https://github.com/ORNL/oscar/issues).

Turnkey, self-hosted **Zero-Trust Network Access (ZTNA)** and **Centralized SSO / Passkey User Management** stack built entirely with **Docker Compose** for federated [ORNL/oscar](https://github.com/ORNL/oscar) (`4.0.0+`) deployments.

Designed for non-IT administrators and periodic security patching, `oscar-federation-hub` replaces heavy Kubernetes/custom-gateway control planes with three widely audited, battle-tested open-source components managed by a single script (`oscar-hub.sh`):

1. **[Headscale](https://github.com/juanfont/headscale) + Official [Tailscale](https://tailscale.com/) WireGuard Client** — Self-hosted WireGuard mesh VPN control plane with a built-in encrypted **DERP relay** over HTTPS (`443`) and strict **deny-by-default Hub-and-Spoke ACLs**. Field OSCAR servers dial outbound with zero inbound firewall ports and zero privileged containers (`TS_USERSPACE=true`, `read_only: true`, `cap_drop: ALL`), and sites are completely isolated from one another.
2. **[Caddy](https://caddyserver.com/)** — Memory-safe Go reverse proxy providing automatic per-site Let's Encrypt HTTPS (**HTTP-01** — zero cloud DNS API keys stored on the Hub), zero-downtime `caddy reload`, and streaming-safe WebSocket/SSE proxying over WireGuard.
3. **[Authentik](https://goauthentik.io/)** (`2026.8+`, zero Redis, zero Docker socket mount) — Central identity provider with a browser admin console (`https://auth.<hub-domain>/if/admin/`), pre-wired OSCAR RBAC groups (`oscar-admins`, `oscar-operators`, `oscar-viewers`), **1-tap single-use Passkey onboarding**, **domain-level forward-auth** enforcing instant revocation at Caddy, and shared **OIDC SSO**.
4. **OSCAR Federation Hub Control Center (`https://<hub-domain>/`)** — Unprivileged (`UID 10003`, `read_only: true`, `cap_drop: ALL`, **zero Docker socket mount**) web UI paired with a strictly allowlisted host systemd agent (`oscar-hub-agent`). OSCAR Site Admins (`oscar-admins`), Operators (`oscar-operators`), and Viewers (`oscar-viewers`) see a clean site launcher with live WireGuard online/offline badges; Hub Administrators (`authentik Admins`) manage **Sites & Tunnels**, **Users & Passkey Invites**, **Tested Security Updates (with Breaking-Change Protection)**, and **Atomic Backups & Restore** entirely in the browser with zero SSH required.

---

## Architecture & Security Guarantees

- **Zero Client VPN Needed for Operators:** Only the Hub (`hub-tailscale`) and field OSCAR servers (`oscar-tunnel`) join the Headscale WireGuard mesh. Operators and reviewers simply open `https://<site>.<hub-domain>` in any browser with real public HTTPS (so Passkeys work on Windows, macOS, iOS, and Android with zero Root CA install).
- **100% Unprivileged Zero-Capability Containers & Segmented Networks:** `hub-tailscale`, `hub-console`, `authentik-server`, `authentik-worker`, `headscale`, and `caddy` run with `cap_drop: ALL` and `no-new-privileges: true` (zero `/var/run/docker.sock` mount), separated across 5 least-privilege Docker networks (`caddy_edge_net`, `authentik_db_net` `internal: true`, `console_net`, `headscale_net`, `tunnel_net`) so only `caddy` can reach `hub-tailscale:1055` or `headscale:8080`.
- **Zero Lateral Movement & Mandatory Per-Site Tunnel Secrets:** Headscale's Hub-and-Spoke ACL (`templates/headscale-acl.hujson.tmpl`) permits *only* `tag:oscar-hub-gateway` to connect to `tag:oscar-site` on ports `443` (live OSCAR) and `18444` (Practice Sandbox proxy), and to `tag:oscar-academy` on port `18445` (Multi-Tenant OSCAR Academy). Neither operational sites nor Academy hosts can connect laterally to one another or to the Hub control plane. Every registered site uses its own dedicated per-site tunnel shared secret (`state/secrets/site-tunnel-secrets/<slug>.txt` -> root-only `0600` `/etc/caddy/site-secrets/<slug>.caddy`, with zero shared global tunnel secret), Academy uses its own dedicated 32-byte shared secret (`X-Oscar-Academy-Secret`), and cross-subdomain credentialed CORS is blocked across all sites, sandboxes, and Academy.
- **Offline Local Passkeys Always Preserved & Hardware/Biometric UV:** Each OSCAR server keeps local `authSource = "local"` accounts and offline hardware/platform Passkeys untouched on the LAN if wide-area connectivity drops. Hub Passkey flows enforce `user_verification: required` (biometric or PIN).
- **Instant Access Revocation:** Because Caddy checks Authentik's embedded forward-auth outpost directly on requests (and OIDC + forward-auth both enforce `policy-oscar-require-role-group`), disabling a user or changing their OSCAR role revokes active Authentik sessions immediately across all sites.
- **Encrypted Backups & Signed Upgrades:** `backup` creates AES-256-CBC (PBKDF2 600,000 iterations) encrypted `.tar.gz.enc` archives using root-only `state/secrets/hub-backup-key.txt` (never mounted into `hub-console`); `upgrade --pull` verifies `root:root` repository ownership and cryptographic git commit/tag signatures (`state/trusted-git-signers` or GPG keyring, with explicit `--allow-unsigned` break-glass CLI override).
- **Optional Least-Privilege Console API Token:** By default `hub-console` mirrors `state/secrets/authentik-api-token.txt`; operators may create a scoped Authentik RBAC service-account token (user/group/recovery/webauthn/session permissions only) and save it to `state/secrets/console-authentik-api-token.txt` (`0600 root:root`), which `oscar-hub.sh` automatically prefers for `hub-console`.

---

## Prerequisites on the Hub Server

1. A Linux server or VM (Ubuntu 24.04 LTS recommended, 2+ vCPU, 4–8 GB RAM) with:
   - Inbound **TCP `80`** and **TCP/UDP `443`** open (Caddy HTTPS, ACME HTTP-01, and Headscale embedded DERP relay)
   - Inbound **UDP `3478`** recommended (Headscale STUN for direct UDP WireGuard; sites behind strict firewalls automatically fall back to outbound **TCP `443`** DERP)
2. Wildcard DNS pointing to the Hub's public IP:
   - `hub.example.org` → Hub IP
   - `*.hub.example.org` → Hub IP (covers `auth.*`, `vpn.*`, `academy.*`, `<site>.*`, and `<site>-sandbox.*`)

### Host SSH & Cloud Firewall Hardening (Recommended Before Public Exposure)

Because the Hub VM sits on a public IP, harden host SSH before enabling public traffic:

1. **Enforce key-only SSH (`sshd_config.d`):** Drop in `/etc/ssh/sshd_config.d/99-oscar-hardening.conf` with `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AuthenticationMethods publickey`, `X11Forwarding no`, `MaxAuthTries 3`, and `AllowUsers <admin-user>`, validate with `sudo sshd -t`, reload `ssh`, and verify a fresh login before closing your active session.
2. **Enable `fail2ban`:** Install `fail2ban` + `python3-systemd` and enable an `[sshd]` jail (`backend = systemd`, `journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd` on Ubuntu 24.04+).
3. **Restrict inbound `22/tcp` at the cloud VPC firewall:** After verifying out-of-band console/tunnel access works even when Docker/Headscale are stopped (for example, GCP Identity-Aware Proxy `35.235.240.0/20` via `gcloud compute ssh --tunnel-through-iap`), remove `0.0.0.0/0` on `22/tcp` and allow only your cloud IAP range (and optional static admin egress IP). Never lock `22/tcp` before proving out-of-band access succeeds.
4. **Pause cleanly when offline:** If taking the Hub offline for extended maintenance, stop the Docker stack and disable `oscar-hub-agent.timer` and `oscar-hub-agent.path` until resume; keep `80/tcp` ready on resume so Caddy can renew Let's Encrypt ACME HTTP-01 certificates before their 90-day expiry.

---

## 3-Step Quickstart

### Step 1 — Install Docker (if needed) & Initialize the Hub

```bash
git clone https://github.com/ORNL/oscar-federation-hub.git
cd oscar-federation-hub

# Optional: install official Docker Engine & Compose v2 on Ubuntu/Debian
sudo ./oscar-hub.sh install-prereqs

# Initialize secrets, strict WireGuard ACL, Authentik Blueprint, and Caddy HTTPS
sudo ./oscar-hub.sh init --domain hub.example.org --admin-email secops@example.org
```

All generated credentials and site keys are written with `0600` permissions inside `state/` (excluded by `.gitignore`).

### Step 2 — Register Each Federated OSCAR Site

Mint a single-use scoped Headscale enrollment key (`tag:oscar-site`) and publish both the operational console (`https://north-gate.hub.example.org`) and its isolated ephemeral **Practice Sandbox** (`https://north-gate-sandbox.hub.example.org`) with zero-downtime Caddy reload:

```bash
sudo ./oscar-hub.sh add-site north-gate --display-name "North Gate Portal"
```

Copy `state/tokens/north-gate.key` securely to that OSCAR server and run OSCAR's built-in remote-access command:

```bash
# Ubuntu Server 24.04 LTS
sudo bash oscar.sh remote-access enable \
  --domain hub.example.org \
  --service north-gate \
  --auth-key-file /root/north-gate.key
sudo shred -u /root/north-gate.key
```

```powershell
# Windows 11 + WSL 2 (Administrator PowerShell)
.\oscar.bat remote-access enable `
  -Domain hub.example.org `
  -Service north-gate `
  -AuthKeyFile C:\Users\Admin\north-gate.key
Remove-Item -Force C:\Users\Admin\north-gate.key
```

### Step 3 — Onboard Operators & Reviewers with 1-Tap Passkeys + Training Video

Either manage users in the browser at **`https://auth.hub.example.org/if/admin/`** (assigning `oscar-admins`, `oscar-operators`, or `oscar-viewers` and clicking **Create recovery link** for a 1-tap Passkey setup link), **or** run one command on the Hub to generate a ready-to-send 2-step onboarding email containing both their single-use Passkey setup link and the direct link to **Video Guide #34** (*Launch the Training Sandbox & Start Your First Lab*):

```bash
sudo ./oscar-hub.sh invite-user j.rivera \
  --email j.rivera@example.org \
  --name "Jordan Rivera" \
  --group oscar-operators \
  --site north-gate
```

See **[docs/OSCAR_NODE_SETUP.md](docs/OSCAR_NODE_SETUP.md)** for wiring **Trusted Tunnel Header SSO (`X-Authentik-Username` + `X-Authentik-Groups`)**, **OIDC SSO**, **Multi-Node Federation (`oscar_fed_*`)**, and offline local break-glass accounts.

### Optional — Publish Multi-Tenant OSCAR Academy (`ORNL/oscar#187`)

To give evaluators, testers, and trainees their own collision-free **Personal Isolated Sandbox** at `https://academy.<hub-domain>/` (authenticated purely via Caddy + Authentik `forward_auth` + a dedicated 32-byte `X-Oscar-Academy-Secret`, isolated from operational sites and OIDC callbacks):

```bash
# Default WireGuard tunnel mode (tag:oscar-academy -> :18445 only)
sudo ./oscar-hub.sh add-academy \
  --slug academy \
  --display-name "OSCAR Academy" \
  --node-name oscar-academy

# Or route to a co-located / LAN Academy host instead of WireGuard
sudo ./oscar-hub.sh add-academy --local-upstream 198.51.100.25:18445

# Inspect Academy route, mode, and WireGuard peer online status
sudo ./oscar-hub.sh academy-status

# Scale horizontally to a multi-node load-aware sticky Academy pool (activates academy-router)
sudo ./oscar-hub.sh academy-node-add --node-name oscar-academy-2 --display-name "Academy Node 2"
sudo ./oscar-hub.sh academy-list
sudo ./oscar-hub.sh academy-node-remove oscar-academy-2 --yes

# Put Academy into Testing / Maintenance Mode (Hub Admins bypass)
sudo ./oscar-hub.sh maintenance on academy --reason "Updating training curriculum"
sudo ./oscar-hub.sh maintenance off academy

# Cleanly remove Academy route, secret, metadata, and WireGuard peer(s)
sudo ./oscar-hub.sh remove-academy
```

When Academy is enabled, an **OSCAR Academy (Personal Isolated Sandbox)** launch card appears automatically on the Hub Control Center and landing portal; when unconfigured, it remains completely hidden. With a single Academy node, Caddy routes directly with zero extra containers. Adding a second node via `academy-node-add` automatically activates the unprivileged zero-dependency Go `academy-router` sidecar (`profiles: ["academy-pool"]`, `UID 10004`, `FROM scratch`) for load-aware placement across free seats, HMAC-signed user-bound sticky sessions, cookieless reconnect to existing sessions, and zero-downtime draining (active trainees stay pinned on a draining node while new trainees route to open nodes). Both `academy` and `academy-router` slugs are reserved so operational `add-site` registrations cannot collide with Academy routing.

### Opt-In OSCAR-MIKE Phone Detector Ingest (`mobile-ingest`)

Field phones running **OSCAR-MIKE** can push live readings and alarm N42 spectra through the Hub's public HTTPS endpoint (`https://<site>.<hub-domain>`) without joining any VPN/WireGuard mesh or opening inbound facility firewall ports. This route is **disabled by default** on every site and enabled explicitly per site:

```bash
# Enable narrow L7 ingest route ONLY for GET/POST /sensorhub/buckets/mobile/<lane>[/live|/event[/<id>]]
sudo ./oscar-hub.sh mobile-ingest on north-gate

# Inspect status across all registered sites (or one site)
sudo ./oscar-hub.sh mobile-ingest status

# Disable immediately (zero-downtime Caddy reload)
sudo ./oscar-hub.sh mobile-ingest off north-gate
```

When enabled for a site, Caddy enforces strict Layer-7 path matching (`GET`/`POST` on `/sensorhub/buckets/mobile/<lane>` only), enforces an `18MB` edge request-body cap (`request_body { max_size 18MB }`), strips `Cookie`, `Set-Cookie`, `X-Authentik-*`, `X-Oscar-Tunnel-Secret`, and `X-Hub-Internal-Secret` so phones authenticate statelessly with lane-bound `Authorization: Bearer oscar_mob_*` tokens (or explicit Basic `allowedUsers`) and can never spoof Trusted Tunnel SSO or carry browser sessions, respects Hub Maintenance Mode (`503`), and leaves every other site path (`/`, `/login`, `/admin`, `/sensorhub/api/*`, other buckets) locked behind Authentik Zero-Trust Forward-Auth.

---

## Day-2 Administration (Browser UI & CLI) & Breaking-Change Protection

### Friendly Browser Management (`https://<hub-domain>/`)

After Step 1 (`init`), Hub Administrators signed in with an `authentik Admins` account can manage day-2 operations directly at **`https://<hub-domain>/`** (while `oscar-admins`, `oscar-operators`, and `oscar-viewers` receive the site launcher without Hub user-creation or site-management rights):

- **Sites & Tunnels (`#sites`):** View live WireGuard online/offline status, click **+ Add OSCAR Site** to create a route and copy/download the single-use setup key + Linux/Windows command, rotate site keys, remove decommissioned sites, and reveal/copy Zero-Click SSO setup values (`X-Authentik-Username`, `X-Authentik-Groups`, shared secret).
- **Users & Invites (`#users`):** Click **+ Invite User / Tester** to create/update an Authentik account, pick their OSCAR role (`Operator`, `Viewer`, `Administrator`), and immediately copy or open a ready-to-send **2-step Passkey + Video Guide #34 onboarding email**; see Passkey enrollment status; mint fresh 72-hour Passkey links; change roles; or **Suspend** (instantly terminating active Authentik sessions and blocking access at Caddy).
- **Updates & Backups (`#updates`):** Inspect live 7-container health and RAM/disk footprint, run **Check for Updates**, apply tested ORNL Hub updates with live progress, download atomic `.tar.gz` backups, or run one-click backup restore.

### Breaking-Change Safety Guard on Hub Updates

Updating via the UI (**Apply Tested Hub Update**) or CLI (`sudo ./oscar-hub.sh upgrade --pull`) enforces four layers of breaking-change protection before modifying running containers:

1. **Tested ORNL Pins Only:** Upgrades apply tested `versions.env` pins + matching Caddy/Blueprint templates from `ORNL/oscar-federation-hub`, never floating `:latest` tags. Upstream component advisories are shown separately as read-only intelligence.
2. **PostgreSQL Major-Version Guard:** Inspects the live database `PG_VERSION` and **blocks** major-version jumps (e.g., PostgreSQL `16` -> `17`) that would break the data directory without a dump/restore migration.
3. **Authentik Sequential-Minor & Downgrade Guard:** **Blocks** skipping an Authentik quarterly minor release (e.g., `2026.8` -> `2027.2` skipping `2026.11`) or in-place downgrades, because Authentik database migrations are sequential and one-way.
4. **Config Validation + Atomic Backup + Automatic Rollback:** Validates `compose.yaml` and `Caddyfile` syntax before restart, automatically creates a verified atomic backup (`Authentik PostgreSQL dump + Headscale DB + state/`), and **automatically rolls back** the repo and restores the pre-upgrade backup if any container fails healthchecks.

### Equivalent CLI Reference

```bash
# Inspect Hub containers, connected WireGuard sites, URLs, and pinned versions
sudo ./oscar-hub.sh status

# Check pinned versions.env tags against latest upstream GitHub releases
./oscar-hub.sh check-updates

# Create an atomic backup of Authentik PostgreSQL, Headscale DB, and state/
sudo ./oscar-hub.sh backup

# Restore Authentik PostgreSQL, Headscale DB, and state/ from a backup archive
sudo ./oscar-hub.sh restore state/backups/oscar-hub-backup-<timestamp>.tar.gz

# Apply tested security patches with pre-flight guards, automatic backup, and auto-rollback
sudo ./oscar-hub.sh upgrade --pull

# Remove a decommissioned site (revokes WireGuard access & removes Caddy routes immediately)
sudo ./oscar-hub.sh remove-site north-gate

# Publish, scale, inspect, or remove Multi-Tenant OSCAR Academy
sudo ./oscar-hub.sh add-academy
sudo ./oscar-hub.sh academy-node-add --node-name oscar-academy-2 --display-name "Academy Node 2"
sudo ./oscar-hub.sh academy-list
sudo ./oscar-hub.sh academy-status
sudo ./oscar-hub.sh academy-node-remove oscar-academy-2 --yes
sudo ./oscar-hub.sh remove-academy
```

---

## Visual Walkthrough & How-To Video Guides

- **Video Guide #35 — Deploy, Connect & Patch the Zero-Trust Federation Hub (`ORNL/oscar-video-guides`):** [`35-federation-hub-setup-site-connect-and-patching.mp4`](https://github.com/ORNL/oscar-video-guides/blob/main/videos/35-federation-hub-setup-site-connect-and-patching.mp4)
- **Video Guide #21 — Onboard Authentik SSO Passkey Users & Instant Revocation (`ORNL/oscar-video-guides`):** [`21-federated-sso-passkey-onboarding-and-revocation.mp4`](https://github.com/ORNL/oscar-video-guides/blob/main/videos/21-federated-sso-passkey-onboarding-and-revocation.mp4)

![OSCAR Federation Hub Control Center — Sites & Tunnels showing live WireGuard online badges, Practice Sandbox shortcuts, + Add OSCAR Site, and Zero-Click SSO setup values](docs/images/01-federation-hub-portal.png)

![OSCAR Federation Hub Control Center — Users & Invites showing the ready-to-send 2-step Passkey setup link and Sandbox Video #34 onboarding email modal](docs/images/02-hub-users-and-invite-modal.png)

![OSCAR Federation Hub Control Center — Updates & Backups showing live 7-container health, Built-in Breaking-Change Protection, tested ORNL pin vs. upstream advisory table, and atomic backups with Download and Restore](docs/images/03-hub-updates-and-backups.png)

![OSCAR Users & Access Sign-In & SSO Policy showing OIDC SSO and Zero-Trust Tunnel SSO headers X-Authentik-Username and X-Authentik-Groups](docs/images/03-oscar-users-ztna-sso-policy.png)

---

## Pinned Versions & Automated Updates

Container tags are pinned in [`versions.env`](versions.env) rather than floating `:latest` tags so field deployments remain reproducible and easy to audit. GitHub Dependabot and `.github/workflows/ci.yml` validate `shellcheck`, Docker Compose rendering, Caddyfile syntax, and `tests/test-oscar-hub.sh` automatically on every update.

## License

Mozilla Public License 2.0 ([LICENSE](LICENSE)).
