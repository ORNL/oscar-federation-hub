# Connecting OSCAR 4.0+ Nodes to `oscar-federation-hub`

This guide walks through connecting one or more **OSCAR `4.0.0+`** servers (Ubuntu Server 24.04 LTS or Windows 11 + WSL 2) to the self-hosted **OSCAR Federation Hub** (Headscale + Caddy + Authentik on Docker Compose) so you can:

1. Reach firewalled or NATed OSCAR sites over outbound-only encrypted WireGuard/HTTPS (`https://<site>.hub.example.org`) with zero inbound firewall port-forwards.
2. Add, suspend, or change roles for operators across every federated OSCAR site from Authentik (`oscar-admins` -> `Administrator`, `oscar-operators` -> `Operator`, `oscar-viewers` -> `Viewer`) with instant revocation at Caddy.
3. Preserve **local offline Passkeys and passwords** on each OSCAR server so on-site staff can always sign in over the local LAN even if the wide-area network is disconnected.

---

## 1. Hybrid Identity Model (Central SSO + Local Offline Access)

OSCAR stores an explicit `authSource` per user record (`local`, `oidc`, or `tunnel`):

- **Central Federated Users (`tunnel` / `oidc`):** Provisioned automatically on first sign-in and synchronized on every login from Authentik's group claims (`oscar-admins`, `oscar-operators`, `oscar-viewers`). Disabling or removing a user in Authentik immediately cuts off remote access at Caddy across every connected site and Practice Sandbox.
- **Local Site Accounts (`local`):** Created inside OSCAR's **Users & Access** (`/users`) page (PBKDF2 passwords, YubiKeys, Windows Hello / Touch ID / Android Passkeys, or printable QR/email invites). Central Authentik headers or OIDC claims **never overwrite** the role of a `local` account, guaranteeing uninterrupted LAN break-glass access during WAN outages.

---

## 2. Step-by-Step Setup on Each OSCAR Node

### Step 2.1 — Attach the Outbound WireGuard Tunnel Sidecar

On the Hub server, register the OSCAR site (which provisions both `https://north-gate.hub.example.org` for live operations and `https://north-gate-sandbox.hub.example.org` for the isolated Practice Sandbox on the same WireGuard node):

```bash
sudo ./oscar-hub.sh add-site north-gate --display-name "North Gate Portal"
```

Copy `state/tokens/north-gate.key` to the OSCAR server and run OSCAR's built-in remote-access command (delete the temporary key file afterward — OSCAR enrolls the node once and stores its persistent WireGuard state inside `$STORAGE_ROOT/remote-access/tailscale-state/` with `0700` permissions, automatically included in encrypted `oscar backup` archives):

- **Ubuntu Server 24.04 LTS (`oscar.sh`):**
  ```bash
  sudo bash /srv/oscar/oscar.sh remote-access enable \
    --domain hub.example.org \
    --service north-gate \
    --auth-key-file /root/north-gate.key
  sudo shred -u /root/north-gate.key
  ```
- **Windows 11 + WSL 2 (`oscar.bat`, Administrator PowerShell):**
  ```powershell
  .\oscar.bat remote-access enable `
    -Domain hub.example.org `
    -Service north-gate `
    -AuthKeyFile C:\Users\Admin\north-gate.key
  Remove-Item -Force C:\Users\Admin\north-gate.key
  ```

Verify the sidecar container is healthy (`oscar-tunnel-1` runs alongside `oscar-gateway-1`, `oscar-oscar-1`, and `oscar-postgres-1`):

```bash
sudo bash /srv/oscar/oscar.sh remote-access status
```

---

### Step 2.2 — Configure Direct Zero-Click SSO in OSCAR (`Users & Access -> Sign-In & SSO Policy`)

Sign into OSCAR Viewer as an `Administrator`, open **Users & Access (`/users`)**, and select the **Sign-In & SSO Policy** tab.

#### Recommended: Zero-Click Trusted Tunnel Header SSO (Authentik Forward-Auth via Caddy)

Caddy verifies every browser session against Authentik's embedded forward-auth outpost and injects `X-Authentik-Username`, `X-Authentik-Groups`, and your shared `X-Oscar-Tunnel-Secret` over the encrypted WireGuard tunnel. Operators who signed in once with their Authentik Passkey open any site or Practice Sandbox with zero second login prompt:

| OSCAR Field | Value |
| :--- | :--- |
| **Enable Trusted Tunnel Header SSO** | `ON` |
| **Verified Tunnel User Header** | `X-Authentik-Username` |
| **Verified Tunnel Groups Header** | `X-Authentik-Groups` |
| **Tunnel Shared Secret** | Dedicated per-site secret from `state/secrets/site-tunnel-secrets/<slug>.txt` (visible to Hub Admins under **Reveal Shared Secrets**; no global shared secret is used) |
| **IdP Administrator Group** | `oscar-admins` |
| **IdP Operator Group** | `oscar-operators` |
| **Auto-Provision Unrecognized Tunnel Users as Viewer** | `ON` (for `oscar-viewers` members) |
| **External SSO Admin Console URL** | `https://auth.hub.example.org/if/admin/` |

> **Security Note:** Caddy strips any client-supplied `X-Authentik-*` and `X-Oscar-Tunnel-Secret` headers before running Authentik forward-auth, and OSCAR ignores identity headers unless `X-Oscar-Tunnel-Secret` matches in constant time — preventing header spoofing on both the public edge and the local LAN.

![OSCAR Users & Access Sign-In & SSO Policy showing OIDC SSO and Zero-Trust Tunnel SSO headers X-Authentik-Username and X-Authentik-Groups](images/03-oscar-users-ztna-sso-policy.png)

#### Optional Companion: Interactive Authentik OIDC SSO

You may also configure OSCAR's interactive **Sign in with Organization SSO** button on `/login` using the pre-wired Blueprint provider:

| OSCAR Field | Value |
| :--- | :--- |
| **Enable OIDC Single Sign-On** | `ON` |
| **SSO Button Label** | `Organization SSO` |
| **OIDC Issuer URL** | `https://auth.hub.example.org/application/o/oscar-federation-sso/` |
| **OIDC Client ID** | `oscar-federation-hub` |
| **OIDC Client Secret** | Contents of `state/secrets/oidc-client-secret.txt` on the Hub |
| **OIDC Scopes** | `openid profile email groups` |
| **IdP Administrator / Operator Group** | `oscar-admins` / `oscar-operators` |

---

## 3. Multi-Node Data Federation (`oscar_fed_*` Service Tokens)

Human SSO protects browser access, while **Node-to-Node Federation** (National View, Multi-Pass Vehicle Search, Cross-Node Linked Adjudication, and Consolidated `VEHICLE_INCIDENT` Reports) uses dedicated revocable `oscar_fed_*` Bearer tokens so offboarding a human user never breaks site-to-HQ telemetry.

Caddy automatically allows scoped cross-site CORS within `*.<hub-domain>` and routes `/sensorhub/api/*`, `/sensorhub/mqtt`, `/sensorhub/sos`, and `/sensorhub/sps` requests carrying `Authorization: Bearer oscar_fed_...` directly to OSCAR's constant-time token verifier (while stripping all Trusted Tunnel SSO headers on that path):

1. On the remote OSCAR site, open **Users & Access (`/users`) -> Federation Tokens**, mint a `Viewer` or `Operator` token (`oscar_fed_...`).
2. On your primary/HQ OSCAR Viewer, open **Servers (`/servers?auth=bearer`)**, click **Add Server**, enter `<remote-slug>.hub.example.org` on port `443` (`HTTPS`), select **Federation Service Token**, paste the token, and save.

---

### Optional: OSCAR-MIKE Phone Detector Mobile Ingest Route (`--mobile-ingest`)

Android phones running the **OSCAR-MIKE** app authenticate with HTTP Basic against a dedicated OSCAR `mobile-ingest` account (created in `/users`, upload-only, zero browser UI access) and post readings to `https://<site>.<hub-domain>/sensorhub/buckets/mobile/<lane>`.

By default, every site route keeps all paths behind Authentik Forward-Auth. To allow OSCAR-MIKE phones to upload directly over the Hub without joining the WireGuard mesh, opt in explicitly per site:

```bash
# Enable at site creation
sudo ./oscar-hub.sh add-site north-gate --display-name "North Gate Portal" --mobile-ingest

# Or toggle on an existing site
sudo ./oscar-hub.sh mobile-ingest on north-gate
```

When enabled, Caddy restricts bypass traffic strictly to `GET`/`POST` on `/sensorhub/buckets/mobile/<lane>`, strips `X-Authentik-*`, `X-Oscar-Tunnel-Secret`, and `X-Hub-Internal-Secret`, respects Maintenance Mode (`503`), and keeps every other path (`/`, `/login`, `/admin`, `/users`, `/sensorhub/api/*`) protected by Authentik Zero-Trust Forward-Auth.

---

## 4. Onboarding Users with 1-Tap Passkeys & Training Video Guide #34

The bundled Blueprint (`blueprints/oscar-federation.yaml.tmpl`) pre-wires two Passkey flows automatically:
- **`oscar-passkey-onboarding`** — single-use Passkey setup flow bound as the Brand's Recovery Flow.
- **`oscar-passkey-login`** — passwordless Passkey sign-in flow (**Use a security key**) on Authentik's login card.

To create an account and print a ready-to-send 2-step onboarding email (Step 1: 1-tap Passkey setup link; Step 2: direct deep link to **Video Guide #34** showing how to launch the Practice Sandbox):

```bash
sudo ./oscar-hub.sh invite-user j.rivera \
  --email j.rivera@example.org \
  --name "Jordan Rivera" \
  --role operator \
  --site north-gate
```

## 5. Connecting a Multi-Tenant OSCAR Academy Host (`ORNL/oscar#187`)

Unlike operational sites (`tag:oscar-site` on ports `443` and `18444`), a dedicated **OSCAR Academy** host runs only personal isolated training sandboxes (`:18445`) with zero access to operational sites or OIDC redirects:

1. On the Hub server, register Academy (defaults: `--slug academy`, `--node-name oscar-academy`):
   ```bash
   sudo ./oscar-hub.sh add-academy --display-name "OSCAR Academy"
   ```
   This generates a dedicated 32-byte hex secret (`state/secrets/academy-secrets/academy.txt`, `0600`), mints a single-use Headscale enrollment key scoped strictly to `tag:oscar-academy` (`tag:oscar-hub-gateway -> tag:oscar-academy:18445` only), publishes `https://academy.hub.example.org/`, and displays the **OSCAR Academy (Personal Isolated Sandbox)** launch card in the Hub Control Center.
2. Copy the single-use enrollment key and shared secret securely to the Academy host and enroll it:
   ```bash
   sudo bash oscar.sh academy init --mode hub --hub-secret-file /root/academy-secret.txt
   sudo bash oscar.sh academy enable-tunnel \
     --domain hub.example.org \
     --service academy \
     --auth-key-file /root/academy.key
   sudo shred -u /root/academy.key /root/academy-secret.txt
   ```
3. Verify connectivity from the Hub:
   ```bash
   sudo ./oscar-hub.sh academy-status
   ```

### 5.1 Scaling to a Multi-Node Load-Aware Academy Pool (`academy-node-add`)

When training cohorts outgrow a single Academy host, add one or more additional OSCAR Academy nodes behind the same `https://academy.hub.example.org/` URL without reconfiguring Authentik or existing hosts:

1. On the Hub server, register an additional Academy pool node (each node receives its own dedicated 32-byte `X-Oscar-Academy-Secret` and scoped `tag:oscar-academy` Headscale key):
   ```bash
   sudo ./oscar-hub.sh academy-node-add \
     --node-name oscar-academy-2 \
     --display-name "Academy Node 2"
   ```
   Or attach a co-located/LAN host with `--local-upstream 198.51.100.26:18445`.
2. Copy the new node's secret (`state/secrets/academy-secrets/node-oscar-academy-2.txt`) and enrollment key (`state/tokens/academy-node-oscar-academy-2.key`) to the second Academy host and run:
   ```bash
   sudo bash oscar.sh academy init --mode hub --hub-secret-file /root/node-oscar-academy-2.txt
   sudo bash oscar.sh academy enable-tunnel \
     --domain hub.example.org \
     --service academy-2 \
     --auth-key-file /root/academy-node-oscar-academy-2.key
   sudo shred -u /root/academy-node-oscar-academy-2.key /root/node-oscar-academy-2.txt
   ```
3. Inspect aggregated and per-node seat counts, WireGuard peer status, and drain state:
   ```bash
   sudo ./oscar-hub.sh academy-list
   sudo ./oscar-hub.sh academy-status
   ```
4. To perform zero-downtime maintenance on a single pool node, place that node into drain mode (`oscar.sh academy drain`) — active trainees on that node remain pinned until they finish, while all new launches are routed to open pool nodes. To retire a node permanently from the pool:
   ```bash
   sudo ./oscar-hub.sh academy-node-remove oscar-academy-2 --yes
   ```
   When a pool shrinks back down to a single node, `oscar-hub.sh` automatically stops `academy-router`, clears `COMPOSE_PROFILES`, and returns Caddy to direct single-node routing.

> **Security Note:** Caddy strips any client-supplied `X-Authentik-*`, `X-Oscar-Academy-Secret`, `X-Oscar-Academy-User`, `X-Oscar-Academy-Groups`, `X-Oscar-Tunnel-Secret`, and `X-Hub-Academy-Router-Secret` headers before running Authentik `forward_auth`. In multi-node mode, Caddy authenticates to `academy-router` (`UID 10004`, `tunnel_net` only) with `X-Hub-Academy-Router-Secret`, and `academy-router` strips both that secret and the `OSCAR_ACADEMY_NODE` sticky cookie before injecting the selected node's per-node `X-Oscar-Academy-Secret`.

![Authenticated OSCAR Federation Hub Portal showing connected sites and Practice Sandbox shortcuts](images/01-federation-hub-portal.png)

![Authentik Directory Users console showing centralized user management and instant revocation](images/02-authentik-users-and-passkey-link.png)
