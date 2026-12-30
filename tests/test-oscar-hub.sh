#!/usr/bin/env bash
set -Eeuo pipefail

script_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(CDPATH='' cd -- "$script_dir/.." && pwd -P)

tmp_root=$(mktemp -d)
cleanup() {
    rm -rf -- "$tmp_root"
}
trap cleanup EXIT

assert_file_mode() {
    local file=$1 expected=$2 actual
    [[ -f $file ]] || { printf 'FAIL: expected file %s\n' "$file" >&2; exit 1; }
    actual=$(stat -c '%a' "$file")
    [[ $actual == "$expected" ]] || {
        printf 'FAIL: %s mode=%s expected=%s\n' "$file" "$actual" "$expected" >&2
        exit 1
    }
}

assert_contains() {
    local file=$1 pattern=$2
    grep -Fq -- "$pattern" "$file" || {
        printf 'FAIL: %s did not contain %s\n' "$file" "$pattern" >&2
        exit 1
    }
}

assert_not_contains() {
    local file=$1 pattern=$2
    if grep -Fq -- "$pattern" "$file"; then
        printf 'FAIL: %s must NOT contain %s\n' "$file" "$pattern" >&2
        exit 1
    fi
}

printf '1. Testing Docker Compose ZTNA init (--dry-run) lifecycle...\n'
state_a="$tmp_root/state-hub"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" init \
    --domain hub.example.org \
    --admin-email secops@example.org \
    --public-ip 198.51.100.10 \
    --dry-run >/dev/null

assert_file_mode "$state_a/hub.env" 600
assert_file_mode "$state_a/compose.env" 600
assert_file_mode "$state_a/secrets/oidc-client-secret.txt" 600
assert_file_mode "$state_a/secrets/authentik-api-token.txt" 600
assert_file_mode "$state_a/secrets/hub-console-internal-secret.txt" 600
assert_file_mode "$state_a/secrets/hub-backup-key.txt" 600
if [[ -e "$state_a/secrets/oscar-tunnel-shared-secret.txt" ]]; then
    printf 'FAIL: legacy global oscar-tunnel-shared-secret.txt must not be created (H-16)\n' >&2
    exit 1
fi
assert_not_contains "$state_a/compose.env" "OSCAR_TUNNEL_SHARED_SECRET="
assert_contains "$state_a/compose.env" "AUTHENTIK_WEB__BASE_URL=https://auth.hub.example.org"

# Ensure hub-backup-key.txt is NEVER mirrored into hub-console secrets (H-13)
[[ ! -e "$state_a/console/secrets/hub-backup-key.txt" ]] || {
    printf 'FAIL: hub-backup-key.txt must never be mirrored into console/secrets\n' >&2
    exit 1
}

# Regression: mirrored console metadata & secret files must preserve exact non-empty contents
# (safe_atomic_write_console_file must not clobber stdin with a python heredoc).
for pair in \
    "hub.env:console/meta/hub.env" \
    "secrets/authentik-api-token.txt:console/secrets/authentik-api-token.txt" \
    "secrets/oidc-client-secret.txt:console/secrets/oidc-client-secret.txt" \
    "secrets/hub-console-internal-secret.txt:console/secrets/hub-console-internal-secret.txt"; do
    src_rel=${pair%%:*}
    dst_rel=${pair#*:}
    [[ -s "$state_a/$dst_rel" ]] || {
        printf 'FAIL: mirrored console file is missing or empty: %s\n' "$dst_rel" >&2
        exit 1
    }
    cmp -s "$state_a/$src_rel" "$state_a/$dst_rel" || {
        printf 'FAIL: mirrored console file does not match source: %s vs %s\n' "$src_rel" "$dst_rel" >&2
        exit 1
    }
done

assert_contains "$state_a/headscale/config/config.yaml" "server_url: https://vpn.hub.example.org"
assert_contains "$state_a/headscale/config/config.yaml" "ipv4: 198.51.100.10"
assert_contains "$state_a/headscale/config/config.yaml" "override_local_dns: false"
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-hub-gateway"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-site:443"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-site:18444"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-academy"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-academy:18445"'
python3 - "$state_a/headscale/config/acl.hujson" <<'PY'
import json, sys
lines = [ln for ln in open(sys.argv[1], encoding="utf-8") if not ln.lstrip().startswith("//")]
acl = json.loads("\n".join(lines))
assert acl["tagOwners"]["tag:oscar-academy"] == ["oscar-academy@"], acl["tagOwners"]
acls = acl["acls"]
assert any(
    r.get("action") == "accept"
    and r.get("src") == ["tag:oscar-hub-gateway"]
    and r.get("dst") == ["tag:oscar-academy:18445"]
    for r in acls
), acls
for r in acls:
    for s in r.get("src", []):
        assert "oscar-academy" not in s, f"Academy must never appear in ACL src: {r}"
PY

assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-admins"
assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-operators"
assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-viewers"
assert_contains "$state_a/rendered/oscar-federation.yaml" "mode: forward_domain"
assert_contains "$state_a/rendered/oscar-federation.yaml" "cookie_domain: \"hub.example.org\""
assert_contains "$state_a/rendered/oscar-federation.yaml" "managed: goauthentik.io/outposts/embedded"
assert_contains "$state_a/rendered/oscar-federation.yaml" "target: !KeyOf app-oscar-federation"
assert_contains "$state_a/rendered/oscar-federation.yaml" "user_verification: required"
assert_contains "$state_a/rendered/oscar-federation.yaml" "webauthn_user_verification: required"
assert_contains "$state_a/rendered/oscar-federation.yaml" '(?![a-z0-9-]+-sandbox\.)'
assert_contains "$state_a/rendered/oscar-federation.yaml" 'hub-gateway|academy)'
assert_contains "$state_a/rendered/oscar-federation.yaml" 'hub\.example\.org/login/oidc/callback$'

assert_contains "$state_a/caddy/Caddyfile" "vpn.hub.example.org"
assert_contains "$state_a/caddy/Caddyfile" "auth.hub.example.org"
assert_contains "$state_a/caddy/Caddyfile" "uri /outpost.goauthentik.io/auth/caddy"
assert_contains "$state_a/caddy/Caddyfile" "handle /outpost.goauthentik.io/auth/*"
assert_contains "$state_a/caddy/Caddyfile" "request_header -X-Oscar-Tunnel-Secret"
assert_contains "$state_a/caddy/Caddyfile" "request_header -X-Oscar-Academy-*"
assert_contains "$state_a/caddy/Caddyfile" "request_header -X-Hub-Internal-Secret"
assert_contains "$state_a/caddy/Caddyfile" "reverse_proxy http://hub-console:8090"
assert_not_contains "$state_a/caddy/Caddyfile" "trusted_proxies private_ranges"
assert_not_contains "$state_a/portal/index.html" "OSCAR Academy (Personal Isolated Sandbox)"

printf '2. Testing add-site (mandatory per-site secrets only), portal XSS safety, invite-user, status, upgrade, and remove-site...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site north-gate \
    --display-name "North Gate Portal" \
    --expire-in 24h \
    --dry-run >/dev/null

assert_file_mode "$state_a/sites/north-gate.env" 600
assert_file_mode "$state_a/tokens/north-gate.key" 600
assert_file_mode "$state_a/secrets/site-tunnel-secrets/north-gate.txt" 600
assert_file_mode "$state_a/caddy/site-secrets/north-gate.caddy" 600
assert_contains "$state_a/sites/north-gate.env" "TUNNEL_SECRET_SCOPE=per-site"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "north-gate.hub.example.org"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "north-gate-sandbox.hub.example.org"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "network_proxy url socks5://hub-tailscale:1055"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "import /etc/caddy/site-secrets/north-gate.caddy"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "oscar-north-gate.oscar.internal:443"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "oscar-north-gate.oscar.internal:18444"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "import oscar_reject_unsafe_paths"
assert_not_contains "$state_a/caddy/sites/north-gate.caddy" 'Access-Control-Allow-Credentials "true"'
assert_not_contains "$state_a/caddy/sites/north-gate.caddy" 'OSCAR_TUNNEL_SHARED_SECRET'
assert_contains "$state_a/portal/index.html" "North Gate Portal"
assert_contains "$state_a/portal/index.html" "https://north-gate.hub.example.org/video-guides/index.html#34-start-training-sandbox-and-academy"

# Ensure no raw per-site secret value leaks into 0644 site .caddy files
raw_site_secret=$(tr -d '\r\n' <"$state_a/secrets/site-tunnel-secrets/north-gate.txt")
assert_not_contains "$state_a/caddy/sites/north-gate.caddy" "$raw_site_secret"
# Verify mirrored per-site metadata and tunnel secret are non-empty and byte-identical
for pair in \
    "sites/north-gate.env:console/meta/sites/north-gate.env" \
    "secrets/site-tunnel-secrets/north-gate.txt:console/secrets/site-tunnel-secrets/north-gate.txt"; do
    src_rel=${pair%%:*}
    dst_rel=${pair#*:}
    [[ -s "$state_a/$dst_rel" ]] || {
        printf 'FAIL: mirrored site file is missing or empty: %s\n' "$dst_rel" >&2
        exit 1
    }
    cmp -s "$state_a/$src_rel" "$state_a/$dst_rel" || {
        printf 'FAIL: mirrored site file does not match source: %s vs %s\n' "$src_rel" "$dst_rel" >&2
        exit 1
    }
done

# Legacy global fallback is closed (H-16): --use-global-tunnel-secret must be rejected, and
# pre-existing sites without TUNNEL_SECRET_SCOPE auto-migrate to their own distinct per-site secret.
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site north-gate --use-global-tunnel-secret --dry-run >/dev/null 2>&1; then
    printf 'FAIL: --use-global-tunnel-secret must be rejected (H-16)\n' >&2
    exit 1
fi
cat >"$state_a/sites/legacy-site.env" <<'EOF'
SITE_SLUG=legacy-site
SITE_DISPLAY_NAME=Legacy Gate \x3cscript\x3ealert(1)\x3c/script\x3e
WITH_TRUSTED_HEADERS=true
EOF
chmod 0600 "$state_a/sites/legacy-site.env"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site legacy-site \
    --display-name 'Legacy Gate \x3cscript\x3ealert(1)\x3c/script\x3e' \
    --expire-in 24h \
    --dry-run >/dev/null
assert_file_mode "$state_a/secrets/site-tunnel-secrets/legacy-site.txt" 600
assert_file_mode "$state_a/caddy/site-secrets/legacy-site.caddy" 600
assert_contains "$state_a/caddy/sites/legacy-site.caddy" "import /etc/caddy/site-secrets/legacy-site.caddy"
assert_not_contains "$state_a/caddy/sites/legacy-site.caddy" 'OSCAR_TUNNEL_SHARED_SECRET'
assert_contains "$state_a/sites/legacy-site.env" "TUNNEL_SECRET_SCOPE=per-site"
raw_legacy_secret=$(tr -d '\r\n' <"$state_a/secrets/site-tunnel-secrets/legacy-site.txt")
if [[ $raw_legacy_secret == "$raw_site_secret" ]]; then
    printf 'FAIL: per-site tunnel secrets must be unique per site!\n' >&2
    exit 1
fi
# M-15: portal HTML must NOT decode \x3c into raw <script>
assert_not_contains "$state_a/portal/index.html" "<script>alert(1)</script>"
assert_contains "$state_a/portal/index.html" '\x3cscript\x3e'

if command -v docker >/dev/null 2>&1; then
    printf '3. Validating Docker Compose schema, segmented networks, Caddyfile syntax & live Caddy enforcement...\n'
    docker compose --project-name oscar-hub-test \
        --env-file "$state_a/compose.env" \
        --file "$repo_root/compose.yaml" \
        config -q

    # Verify compose config fails closed when HUB_CONSOLE_INTERNAL_SECRET is empty (C-9)
    empty_env="$tmp_root/empty-secret.env"
    grep -v '^HUB_CONSOLE_INTERNAL_SECRET=' "$state_a/compose.env" >"$empty_env"
    printf 'HUB_CONSOLE_INTERNAL_SECRET=\n' >>"$empty_env"
    if docker compose --project-name oscar-hub-test \
        --env-file "$empty_env" \
        --file "$repo_root/compose.yaml" \
        config -q >/dev/null 2>&1; then
        printf 'FAIL: compose.yaml must fail closed when HUB_CONSOLE_INTERNAL_SECRET is empty\n' >&2
        exit 1
    fi

    # Validate rendered Caddyfile + site snippets + per-site secret imports directly with official pinned Caddy image
    caddy_tag=$(awk -F= '$1 == "CADDY_VERSION" { print $2 }' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            -v "$state_a/caddy/site-secrets:/etc/caddy/site-secrets:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null

        # Live Caddy behavioral verification for H-14, H-15, M-14 (isolated ephemeral container)
        live_caddy_cfg="$tmp_root/live-caddy-test.Caddyfile"
        cat >"$live_caddy_cfg" <<'EOF'
{
	auto_https off
	admin off
}
(oscar_reject_unsafe_paths) {
	@unsafe_path expression `{http.request.orig_uri}.split("?")[0].matches("(?i)(;|\\.\\.|%2e|%2f|%3b|%5c|\\\\)") || {http.request.uri.path}.matches("(?i)(;|\\.\\.|%2e|%2f|%3b|%5c|\\\\)")`
	handle @unsafe_path {
		respond "Bad Request" 400
	}
}
:18080 {
	@hub_cors_preflight {
		method OPTIONS
		path /sensorhub/api/* /sensorhub/mqtt /sensorhub/sos /sensorhub/sps
		header_regexp fed_origin Origin ^https://[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?\.hub\.example\.org$
		not header_regexp excluded_origin Origin ^https://(auth|vpn|portal|console|api|www|hub-gateway|academy|[a-z0-9-]+-sandbox)\.hub\.example\.org$
	}
	@federation_bearer {
		path /sensorhub/api/* /sensorhub/mqtt /sensorhub/sos /sensorhub/sps
		header_regexp fed_auth Authorization ^Bearer[[:space:]]+oscar_fed_[A-Za-z0-9_-]{16,256}$
	}
	route {
		import oscar_reject_unsafe_paths
		handle /outpost.goauthentik.io/auth/* {
			respond 404
		}
		handle @hub_cors_preflight {
			header Access-Control-Allow-Origin "{http.request.header.Origin}"
			header -Access-Control-Allow-Credentials
			header Vary "Origin"
			respond "" 204
		}
		handle @federation_bearer {
			respond "BEARER_OK" 200
		}
		handle {
			respond "FORWARD_AUTH_REQUIRED" 401
		}
	}
}
EOF
        # shellcheck disable=SC2016
        docker run --rm \
            -v "$live_caddy_cfg:/etc/caddy/Caddyfile:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            sh -ec '
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/tmp/c.log 2>&1 &
pid=$!
trap "kill $pid 2>/dev/null || true" EXIT
sleep 1
check_status() {
  out=$(wget -qS -O - "$@" 2>&1 || true)
  code=$(printf "%s\n" "$out" | grep -oE "HTTP/[0-9.]+ [0-9]+" | tail -n 1 | awk "{print \$2}")
  printf "%s" "$code"
}
# Path traversal / semicolon tricks MUST return 400 BEFORE @federation_bearer
for p in "/sensorhub/api/..;foo/admin" "/sensorhub/api/%2e%2e/users" "/sensorhub/api/a%2fb" "/sensorhub/api/x%3by" "/sensorhub/api/x;y"; do
  c=$(check_status --header="Authorization: Bearer oscar_fed_0123456789abcdef0123" "http://127.0.0.1:18080${p}")
  [ "$c" = "400" ] || { echo "FAIL: expected 400 for $p got $c" >&2; exit 1; }
done
# Short dummy oscar_fed_ header MUST NOT bypass forward-auth
c=$(check_status --header="Authorization: Bearer oscar_fed_" "http://127.0.0.1:18080/sensorhub/api/systems")
[ "$c" = "401" ] || { echo "FAIL: dummy bearer should not match, got $c" >&2; exit 1; }
# Valid >=16 char oscar_fed_ token matches @federation_bearer
c=$(check_status --header="Authorization: Bearer oscar_fed_0123456789abcdef0123" "http://127.0.0.1:18080/sensorhub/api/systems")
[ "$c" = "200" ] || { echo "FAIL: valid bearer should match, got $c" >&2; exit 1; }
# External /outpost.goauthentik.io/auth/* MUST return 404
c=$(check_status "http://127.0.0.1:18080/outpost.goauthentik.io/auth/caddy")
[ "$c" = "404" ] || { echo "FAIL: outpost auth endpoint should return 404, got $c" >&2; exit 1; }
# H-14: CORS preflight allowed for valid site origin WITHOUT Access-Control-Allow-Credentials
cors_ok=$(printf "OPTIONS /sensorhub/api/systems HTTP/1.1\r\nHost: north-gate.hub.example.org\r\nOrigin: https://hq.hub.example.org\r\nConnection: close\r\n\r\n" | nc 127.0.0.1 18080)
printf "%s" "$cors_ok" | grep -q "HTTP/1.1 204" || { echo "FAIL: expected 204 for valid federation CORS preflight" >&2; exit 1; }
printf "%s" "$cors_ok" | grep -iq "Access-Control-Allow-Origin: https://hq.hub.example.org" || { echo "FAIL: missing ACAO for valid site origin" >&2; exit 1; }
if printf "%s" "$cors_ok" | grep -iq "Access-Control-Allow-Credentials"; then
  echo "FAIL: Access-Control-Allow-Credentials must NOT be set on federation CORS preflight" >&2; exit 1
fi
# H-14: Sandbox, Academy, and control-plane origins MUST NOT match CORS preflight
for bad_orig in "https://hq-sandbox.hub.example.org" "https://academy.hub.example.org" "https://auth.hub.example.org" "https://vpn.hub.example.org" "https://portal.hub.example.org"; do
  cors_bad=$(printf "OPTIONS /sensorhub/api/systems HTTP/1.1\r\nHost: north-gate.hub.example.org\r\nOrigin: %s\r\nConnection: close\r\n\r\n" "$bad_orig" | nc 127.0.0.1 18080)
  printf "%s" "$cors_bad" | grep -q "HTTP/1.1 401" || { echo "FAIL: expected 401 for excluded origin $bad_orig" >&2; exit 1; }
done
'
    fi
fi

invite_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user j.rivera \
    --email j.rivera@example.org \
    --group oscar-operators \
    --name "Jordan Rivera" \
    --dry-run)
grep -Fq -- "https://auth.hub.example.org/if/flow/oscar-passkey-onboarding/" <<<"$invite_out"
grep -Fq -- "/video-guides/index.html#34-start-training-sandbox-and-academy" <<<"$invite_out"

status_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" status)
grep -Fq -- "https://north-gate.hub.example.org" <<<"$status_out"
grep -Fq -- "https://north-gate-sandbox.hub.example.org" <<<"$status_out"

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" apply-acl --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" upgrade --dry-run >/dev/null

printf '4. Testing C-7 (agent-tick jobId validation & symlink safety), L-11 (expired key cleanup), and H-17 (Headscale node guard)...\n'
canary_file="$tmp_root/canary.txt"
printf 'UNTOUCHED\n' >"$canary_file"
# Plant symlink in queue/ (must be unlinked, never read)
ln -s "$canary_file" "$state_a/console/data/queue/20261130T000000Z-aaaaaaaaaaaa.request.json"
# Plant invalid traversal jobId in queue/ (must be rejected)
cat >"$state_a/console/data/queue/20261130T000001Z-bbbbbbbbbbbb.request.json" <<'EOF'
{"jobId":"../../escape","action":"refresh-status","params":{},"requestedBy":"admin","createdAt":"2026-11-30T00:00:01Z"}
EOF
# Plant valid jobId whose target result.json is a symlink pointing to canary_file!
valid_jid="20261130T000002Z-cccccccccccc"
ln -s "$canary_file" "$state_a/console/data/jobs/${valid_jid}.result.json"
cat >"$state_a/console/data/queue/${valid_jid}.request.json" <<EOF
{"jobId":"${valid_jid}","action":"refresh-status","params":{},"requestedBy":"admin","createdAt":"2026-11-30T00:00:02Z"}
EOF
# Plant an expired site key to verify L-11 auto-pruning
printf 'stale-expired-key\n' >"$state_a/tokens/expired-site.key"
cat >"$state_a/sites/expired-site.env" <<'EOF'
SITE_SLUG=expired-site
SITE_DISPLAY_NAME=Expired Site
WITH_TRUSTED_HEADERS=true
TUNNEL_SECRET_SCOPE=per-site
KEY_EXPIRES_EPOCH=1000
EOF

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" agent-tick >/dev/null 2>&1
[[ $(cat "$canary_file") == "UNTOUCHED" ]] || {
    printf 'FAIL: C-7 symlink attack modified canary_file!\n' >&2
    exit 1
}
[[ ! -L "$state_a/console/data/jobs/${valid_jid}.result.json" && -f "$state_a/console/data/jobs/${valid_jid}.result.json" ]] || {
    printf 'FAIL: C-7 result.json symlink was not atomically replaced with a regular file\n' >&2
    exit 1
}
[[ ! -e "$state_a/console/escape.result.json" && ! -e "$tmp_root/escape.result.json" ]] || {
    printf 'FAIL: C-7 traversal jobId created file outside jobs/\n' >&2
    exit 1
}
[[ ! -e "$state_a/tokens/expired-site.key" ]] || {
    printf 'FAIL: L-11 expired site key was not pruned by agent-tick\n' >&2
    exit 1
}
rm -f -- "$state_a/sites/expired-site.env"

# H-17: verify Headscale deletion filter NEVER selects hub-gateway or non-oscar-site nodes
hs_filter_out=$(python3 - "$repo_root/oscar-hub.sh" <<'PY'
import json, subprocess, sys
nodes = [
    {"id": 1, "name": "oscar-hub-gateway", "forced_tags": ["tag:oscar-hub-gateway"], "user": {"name": "oscar-hub"}},
    {"id": 2, "name": "oscar-hub-gateway", "forced_tags": ["tag:oscar-site"], "user": {"name": "oscar-sites"}},
    {"id": 3, "name": "oscar-north-gate", "forced_tags": ["tag:oscar-hub-gateway"], "user": {"name": "oscar-hub"}},
    {"id": 4, "name": "oscar-north-gate", "forced_tags": ["tag:oscar-site"], "user": {"name": "oscar-sites"}},
]
cmd = (
    'source <(sed -n "/^select_deletable_site_headscale_nodes()/,/^}/p" "$1"); '
    'printf "GW=%s\\n" "$(select_deletable_site_headscale_nodes "$2" "oscar-hub-gateway")"; '
    'printf "NG=%s\\n" "$(select_deletable_site_headscale_nodes "$2" "oscar-north-gate")"'
)
res = subprocess.run(["bash", "-c", cmd, "_", sys.argv[1], json.dumps(nodes)], capture_output=True, text=True, check=True)
print(res.stdout.strip())
PY
)
[[ $hs_filter_out == $'GW=\nNG=4' ]] || {
    printf 'FAIL: H-17 Headscale node filter output unexpected: %s\n' "$hs_filter_out" >&2
    exit 1
}

printf '5. Testing C-8 & H-13 (encrypted backup, console/data exclusion, safe restore, tar symlink/traversal rejection)...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" backup >/dev/null
enc_backups=("$state_a/backups"/oscar-hub-backup-*.tar.gz.enc)
enc_backup=${enc_backups[0]}
[[ -f $enc_backup ]] || { printf 'FAIL: encrypted backup .tar.gz.enc was not created\n' >&2; exit 1; }

# Decrypt and verify state.tar.gz excludes ./console and ./backups
dec_dir="$tmp_root/dec-verify"
mkdir -p "$dec_dir"
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
    -in "$enc_backup" -out "$dec_dir/bundle.tar.gz" -pass "file:$state_a/secrets/hub-backup-key.txt"
tar -xzf "$dec_dir/bundle.tar.gz" -C "$dec_dir"
if tar -tzf "$dec_dir/state.tar.gz" | grep -Eq '^\./(console|backups)(/|$)'; then
    printf 'FAIL: C-8 state.tar.gz must exclude ./console and ./backups\n' >&2
    exit 1
fi

# Plant post-backup ghost site files and verify restore purges them before extracting state
printf 'SITE_SLUG=ghost-site\n' >"$state_a/sites/ghost-site.env"
printf 'ghost-site.example {}\n' >"$state_a/caddy/sites/ghost-site.caddy"
mkdir -p "$state_a/secrets/site-tunnel-secrets" "$state_a/secrets/academy-secrets" "$state_a/caddy/site-secrets"
printf 'deadbeef\n' >"$state_a/secrets/site-tunnel-secrets/ghost-site.txt"
printf 'deadbeef\n' >"$state_a/secrets/academy-secrets/ghost-academy.txt"
printf 'deadbeef\n' >"$state_a/caddy/site-secrets/ghost-site.secret"

# Verify encrypted restore round-trip works cleanly (offline without docker restart)
OSCAR_HUB_STATE_DIR="$state_a" OSCAR_HUB_RESTORE_SKIP_DOCKER=1 \
    bash "$repo_root/oscar-hub.sh" restore "$enc_backup" --no-safety-backup >/dev/null

for ghost in \
    "$state_a/sites/ghost-site.env" \
    "$state_a/caddy/sites/ghost-site.caddy" \
    "$state_a/secrets/site-tunnel-secrets/ghost-site.txt" \
    "$state_a/secrets/academy-secrets/ghost-academy.txt" \
    "$state_a/caddy/site-secrets/ghost-site.secret"; do
    if [[ -e $ghost ]]; then
        printf 'FAIL: restore did not purge post-backup site file: %s\n' "$ghost" >&2
        exit 1
    fi
done
if ! grep -Fq 'DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public AUTHORIZATION authentik;' "$repo_root/oscar-hub.sh"; then
    printf 'FAIL: cmd_restore must reset Authentik public schema before replaying authentik.sql\n' >&2
    exit 1
fi

# Verify restore REJECTS malicious tarballs (symlink, hardlink, .. traversal, absolute path)
for attack in symlink hardlink traversal abspath; do
    evil_tar="$tmp_root/evil-${attack}.tar.gz"
    python3 - "$evil_tar" "$attack" <<'PY'
import io, sys, tarfile

out_path, attack = sys.argv[1:3]
inner_buf = io.BytesIO()
with tarfile.open(fileobj=inner_buf, mode="w:gz") as tf:
    if attack == "symlink":
        ti = tarfile.TarInfo("evil-link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    elif attack == "hardlink":
        ti = tarfile.TarInfo("evil-hard")
        ti.type = tarfile.LNKTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    elif attack == "traversal":
        ti = tarfile.TarInfo("../escaped.txt")
        data = b"pwn"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    elif attack == "abspath":
        ti = tarfile.TarInfo("/tmp/abs-evil.txt")
        data = b"pwn"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
inner_bytes = inner_buf.getvalue()

with tarfile.open(out_path, mode="w:gz") as outer:
    ti = tarfile.TarInfo("state.tar.gz")
    ti.size = len(inner_bytes)
    outer.addfile(ti, io.BytesIO(inner_bytes))
PY
    if OSCAR_HUB_STATE_DIR="$state_a" OSCAR_HUB_RESTORE_SKIP_DOCKER=1 \
        bash "$repo_root/oscar-hub.sh" restore "$evil_tar" --no-safety-backup >/dev/null 2>&1; then
        printf 'FAIL: C-8 restore should have rejected malicious %s tar archive\n' "$attack" >&2
        exit 1
    fi
done

printf '6. Testing H-18 (root repo ownership guard & signed git pull guard)...\n'
if [[ $(id -u) -ne 0 ]]; then
    if OSCAR_HUB_STATE_DIR="$state_a" OSCAR_HUB_VERIFY_REPO_OWNERSHIP_FORCE=1 \
        bash "$repo_root/oscar-hub.sh" upgrade --dry-run >/dev/null 2>&1; then
        printf 'FAIL: H-18 repo ownership guard should fail when repo is not owned by root\n' >&2
        exit 1
    fi
fi

# Verify upgrade --pull blocks unsigned commits by default (isolated temp repo)
git_origin="$tmp_root/origin.git"
git_clone="$tmp_root/clone"
git init --bare "$git_origin" >/dev/null 2>&1
git clone "$git_origin" "$git_clone" >/dev/null 2>&1
cp -a "$repo_root/oscar-hub.sh" "$repo_root/compose.yaml" "$repo_root/versions.env" \
    "$repo_root/templates" "$repo_root/blueprints" "$repo_root/console" "$repo_root/academy-router" "$git_clone/"
git -C "$git_clone" config user.email "test@example.org"
git -C "$git_clone" config user.name "Test"
git -C "$git_clone" add -A
git -C "$git_clone" commit --no-gpg-sign -m "initial" >/dev/null 2>&1
git -C "$git_clone" push origin HEAD:main >/dev/null 2>&1
git -C "$git_clone" branch -M main
git -C "$git_clone" branch --set-upstream-to=origin/main main >/dev/null 2>&1
git_state="$tmp_root/git-state"
OSCAR_HUB_STATE_DIR="$git_state" bash "$git_clone/oscar-hub.sh" init --domain git.example.org --dry-run >/dev/null
if OSCAR_HUB_STATE_DIR="$git_state" bash "$git_clone/oscar-hub.sh" upgrade --pull --skip-backup >/dev/null 2>&1; then
    printf 'FAIL: H-18 upgrade --pull must fail closed on unsigned commit without --allow-unsigned\n' >&2
    exit 1
fi

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" remove-site north-gate --dry-run >/dev/null
[[ ! -e "$state_a/sites/north-gate.env" && ! -e "$state_a/caddy/sites/north-gate.caddy" \
    && ! -e "$state_a/caddy/site-secrets/north-gate.caddy" \
    && ! -e "$state_a/secrets/site-tunnel-secrets/north-gate.txt" \
    && ! -e "$state_a/tokens/north-gate.key" ]] || {
    printf 'FAIL: remove-site left residual site, caddy, per-site secret, or key files\n' >&2
    exit 1
}

printf '7. Testing input validation & reserved-slug fail-closed behavior (H-17, M-13)...\n'
for bad_slug in "../bad" "hub-gateway" "oscar-hub-gateway" "auth" "vpn" "portal" "console" "api" "www" "academy" "academy-router" "foo-sandbox"; do
    if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site "$bad_slug" --dry-run >/dev/null 2>&1; then
        printf 'FAIL: add-site should have rejected slug: %s\n' "$bad_slug" >&2
        exit 1
    fi
    if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" remove-site "$bad_slug" --dry-run >/dev/null 2>&1; then
        printf 'FAIL: remove-site should have rejected slug: %s\n' "$bad_slug" >&2
        exit 1
    fi
done
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user jsmith --email jsmith@example.org --group root --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invalid group should have been rejected\n' >&2
    exit 1
fi
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user akadmin --email a@example.org --role viewer --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invite-user must reject akadmin\n' >&2
    exit 1
fi
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user alice --email a@example.org --name $'Alice\r\nBcc: evil@x.com' --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invite-user must reject CRLF in --name\n' >&2
    exit 1
fi
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site test-site --expire-in 90days --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invalid Headscale expiration format should have been rejected\n' >&2
    exit 1
fi

printf '8. Verifying per-site Maintenance / Testing Mode CLI & Caddyfile rendering...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site north-gate --display-name "North Gate Portal" --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance on north-gate \
    --reason "Automated regression testing in progress" --allow-users "tyroneharris" --dry-run >/dev/null
grep -q 'MAINTENANCE_MODE=true' "$state_a/sites/north-gate.env"
grep -q 'TUNNEL_SECRET_SCOPE=' "$state_a/sites/north-gate.env"
grep -q '@maintenance_page_blocked' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'authentik Admins' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'Automated regression testing in progress' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'X-Oscar-Maintenance-Bypass' "$state_a/caddy/sites/north-gate.caddy"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance status north-gate | grep -q 'MAINTENANCE ON'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance off north-gate --dry-run >/dev/null
grep -q 'MAINTENANCE_MODE=false' "$state_a/sites/north-gate.env"
grep -q 'TUNNEL_SECRET_SCOPE=' "$state_a/sites/north-gate.env"
if grep -q '@maintenance_page_blocked' "$state_a/caddy/sites/north-gate.caddy"; then
    printf 'FAIL: maintenance guard should be removed when maintenance mode is OFF\n' >&2
    exit 1
fi

printf '9. Testing Multi-Tenant OSCAR Academy routing, secrets, local-upstream, maintenance & cleanup...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-status | grep -Fq 'OSCAR Academy Status : disabled'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-status --json | grep -Fq '"enabled": false'

ac_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-academy \
    --slug academy \
    --display-name "OSCAR Academy" \
    --node-name oscar-academy \
    --dry-run)
grep -Fq -- "oscar.sh academy init --mode hub --hub-secret-file" <<<"$ac_out"
grep -Fq -- "oscar.sh academy enable-tunnel" <<<"$ac_out"
grep -Fq -- "--service academy" <<<"$ac_out"
grep -Fq -- "https://academy.hub.example.org/" <<<"$ac_out"

assert_file_mode "$state_a/academy.json" 600
assert_file_mode "$state_a/tokens/academy.key" 600
assert_file_mode "$state_a/secrets/academy-secrets/academy.txt" 600
assert_file_mode "$state_a/caddy/site-secrets/academy.caddy" 600
assert_file_mode "$state_a/caddy/sites/academy.caddy" 644

raw_academy_secret=$(tr -d '\r\n' <"$state_a/secrets/academy-secrets/academy.txt")
if [[ ! $raw_academy_secret =~ ^[0-9a-f]{64}$ ]]; then
    printf 'FAIL: per-academy secret must be 32-byte (64-char) hex, got len=%s\n' "${#raw_academy_secret}" >&2
    exit 1
fi
# Raw academy secret must NEVER leak into CLI output or 0644 Caddyfile
if grep -Fq -- "$raw_academy_secret" <<<"$ac_out"; then
    printf 'FAIL: add-academy output leaked raw shared secret\n' >&2
    exit 1
fi
assert_not_contains "$state_a/caddy/sites/academy.caddy" "$raw_academy_secret"
assert_contains "$state_a/caddy/site-secrets/academy.caddy" 'header_up X-Oscar-Academy-Secret "'

# Verify mirrored console metadata and academy secret match source
for pair in \
    "academy.json:console/meta/academy.json" \
    "secrets/academy-secrets/academy.txt:console/secrets/academy-secrets/academy.txt"; do
    src_rel=${pair%%:*}
    dst_rel=${pair#*:}
    [[ -s "$state_a/$dst_rel" ]] || {
        printf 'FAIL: mirrored academy file is missing or empty: %s\n' "$dst_rel" >&2
        exit 1
    }
    cmp -s "$state_a/$src_rel" "$state_a/$dst_rel" || {
        printf 'FAIL: mirrored academy file does not match source: %s vs %s\n' "$src_rel" "$dst_rel" >&2
        exit 1
    }
done

# Verify Academy Caddyfile directives & invariants
assert_contains "$state_a/caddy/sites/academy.caddy" "academy.hub.example.org"
assert_contains "$state_a/caddy/sites/academy.caddy" "import oscar_security_headers"
assert_contains "$state_a/caddy/sites/academy.caddy" "import oscar_strip_spoofed_identity"
assert_contains "$state_a/caddy/sites/academy.caddy" "request_header -X-Oscar-Academy-Secret"
assert_contains "$state_a/caddy/sites/academy.caddy" "request_header -X-Oscar-Academy-User"
assert_contains "$state_a/caddy/sites/academy.caddy" "request_header -X-Oscar-Academy-Groups"
assert_contains "$state_a/caddy/sites/academy.caddy" "request_header -X-Oscar-Tunnel-Secret"
assert_contains "$state_a/caddy/sites/academy.caddy" "request_header -X-Hub-Academy-Router-Secret"
assert_contains "$state_a/caddy/sites/academy.caddy" "import oscar_reject_unsafe_paths"
assert_contains "$state_a/caddy/sites/academy.caddy" "import oscar_authentik_forward_auth"
assert_contains "$state_a/caddy/sites/academy.caddy" "flush_interval -1"
assert_contains "$state_a/caddy/sites/academy.caddy" "header_up X-Authentik-Username {http.request.header.X-Authentik-Username}"
assert_contains "$state_a/caddy/sites/academy.caddy" "header_up X-Authentik-Uid {http.request.header.X-Authentik-Uid}"
assert_contains "$state_a/caddy/sites/academy.caddy" "header_up X-Authentik-Groups {http.request.header.X-Authentik-Groups}"
assert_contains "$state_a/caddy/sites/academy.caddy" "reverse_proxy http://oscar-academy.oscar.internal:18445"
assert_contains "$state_a/caddy/sites/academy.caddy" "network_proxy url socks5://hub-tailscale:1055"
assert_contains "$state_a/caddy/sites/academy.caddy" "import /etc/caddy/site-secrets/academy.caddy"
assert_not_contains "$state_a/caddy/sites/academy.caddy" "@federation_bearer"
assert_contains "$state_a/compose.env" "COMPOSE_PROFILES="
assert_not_contains "$state_a/compose.env" "COMPOSE_PROFILES=academy-pool"
[[ ! -e "$state_a/academy-router" ]] || {
    printf 'FAIL: single-node Academy must not activate state/academy-router\n' >&2
    exit 1
}

# Portal HTML surfaces the Academy launch card when configured
assert_contains "$state_a/portal/index.html" "OSCAR Academy (Personal Isolated Sandbox)"
assert_contains "$state_a/portal/index.html" "https://academy.hub.example.org/"

# --quiet suppresses all output & secret hints
quiet_ac_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-academy --no-mint-key --quiet --dry-run)
if [[ -n $quiet_ac_out ]]; then
    printf 'FAIL: add-academy --quiet must produce empty output, got: %s\n' "$quiet_ac_out" >&2
    exit 1
fi

ac_status=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-status)
grep -Fq -- "OSCAR Academy Status : enabled" <<<"$ac_status"
grep -Fq -- "https://academy.hub.example.org/" <<<"$ac_status"
grep -Fq -- "Upstream Mode        : tunnel" <<<"$ac_status"
grep -Fq -- "oscar-academy.oscar.internal:18445" <<<"$ac_status"

# Maintenance mode on Academy
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance on academy \
    --reason "Refreshing Academy labs" --allow-users "tyroneharris" --dry-run >/dev/null
assert_contains "$state_a/caddy/sites/academy.caddy" "@maintenance_page_blocked"
assert_contains "$state_a/caddy/sites/academy.caddy" "Refreshing Academy labs"
assert_contains "$state_a/caddy/sites/academy.caddy" "X-Oscar-Maintenance-Bypass"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance status academy | grep -Fq "MAINTENANCE ON"

# Validate rendered Caddyfile (including Academy + maintenance mode) with pinned Caddy image
if command -v docker >/dev/null 2>&1; then
    caddy_tag=$(awk -F= '$1 == "CADDY_VERSION" { print $2 }' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            -v "$state_a/caddy/site-secrets:/etc/caddy/site-secrets:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
    fi
fi

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance off academy --dry-run >/dev/null
assert_not_contains "$state_a/caddy/sites/academy.caddy" "@maintenance_page_blocked"

# Local-upstream mode validation & Caddyfile rendering
for bad_up in \
    "headscale:8080" \
    "authentik-server:9000" \
    "hub-console:8090" \
    "academy-router:8095" \
    "127.0.0.1:2019" \
    "127.0.0.1:8095" \
    "localhost:2019" \
    "169.254.169.254:80" \
    "http://198.51.100.25:18445" \
    "198.51.100.25:99999" \
    "bad host:18445"; do
    if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-academy --local-upstream "$bad_up" --dry-run >/dev/null 2>&1; then
        printf 'FAIL: add-academy must reject unsafe --local-upstream: %s\n' "$bad_up" >&2
        exit 1
    fi
done

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-academy \
    --local-upstream 198.51.100.25:18445 \
    --dry-run >/dev/null
assert_contains "$state_a/caddy/sites/academy.caddy" "reverse_proxy http://198.51.100.25:18445"
assert_not_contains "$state_a/caddy/sites/academy.caddy" "socks5://hub-tailscale:1055"
ac_local_st=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-status)
grep -Fq -- "Upstream Mode        : local-upstream" <<<"$ac_local_st"
grep -Fq -- "http://198.51.100.25:18445" <<<"$ac_local_st"

if command -v docker >/dev/null 2>&1; then
    caddy_tag=$(awk -F= '$1 == "CADDY_VERSION" { print $2 }' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            -v "$state_a/caddy/site-secrets:/etc/caddy/site-secrets:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null

        # Live Caddy verification: Academy route strips client-spoofed identity/secret headers
        # and injects the Hub's per-academy secret & verified user/groups cleanly.
        live_ac_cfg="$tmp_root/live-academy-test.Caddyfile"
        cat >"$live_ac_cfg" <<'EOF'
{
	auto_https off
	admin off
}
(oscar_strip_spoofed_identity) {
	request_header -X-Authentik-*
	request_header -X-Oscar-Tunnel-Secret
	request_header -X-Oscar-Academy-*
	request_header -X-Hub-Internal-Secret
}
:18082 {
	respond "user={http.request.header.X-Oscar-Academy-User}|groups={http.request.header.X-Oscar-Academy-Groups}|secret={http.request.header.X-Oscar-Academy-Secret}|tunnel={http.request.header.X-Oscar-Tunnel-Secret}" 200
}
:18081 {
	route {
		import oscar_strip_spoofed_identity
		request_header -X-Oscar-Academy-Secret
		request_header -X-Oscar-Academy-User
		request_header -X-Oscar-Academy-Groups
		request_header -X-Oscar-Tunnel-Secret
		# Simulate Authentik forward_auth copying verified headers
		request_header X-Authentik-Username "j.rivera"
		request_header X-Authentik-Groups "oscar-operators"
		reverse_proxy http://127.0.0.1:18082 {
			flush_interval -1
			header_up -X-Oscar-Tunnel-Secret
			header_up -X-Hub-Internal-Secret
			header_up X-Oscar-Academy-User {http.request.header.X-Authentik-Username}
			header_up X-Oscar-Academy-Groups {http.request.header.X-Authentik-Groups}
			header_up X-Oscar-Academy-Secret "hub-verified-secret-hex"
		}
	}
}
EOF
        # shellcheck disable=SC2016
        docker run --rm \
            -v "$live_ac_cfg:/etc/caddy/Caddyfile:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            sh -ec '
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/tmp/c.log 2>&1 &
pid=$!
trap "kill $pid 2>/dev/null || true" EXIT
sleep 1
body=$(wget -qO- \
  --header="X-Oscar-Academy-Secret: spoofed-secret" \
  --header="X-Oscar-Academy-User: akadmin" \
  --header="X-Oscar-Academy-Groups: authentik Admins" \
  --header="X-Oscar-Tunnel-Secret: spoofed-tunnel" \
  "http://127.0.0.1:18081/")
expected="user=j.rivera|groups=oscar-operators|secret=hub-verified-secret-hex|tunnel="
[ "$body" = "$expected" ] || { echo "FAIL: Academy header spoofing check got: $body" >&2; exit 1; }
'
    fi
fi

# Verify Headscale Academy deletion filter NEVER touches gateway or operational sites
ac_filter_out=$(python3 - "$repo_root/oscar-hub.sh" <<'PY'
import json, subprocess, sys
nodes = [
    {"id": 1, "name": "oscar-hub-gateway", "forced_tags": ["tag:oscar-hub-gateway"], "user": {"name": "oscar-hub"}},
    {"id": 2, "name": "oscar-academy", "forced_tags": ["tag:oscar-site"], "user": {"name": "oscar-sites"}},
    {"id": 3, "name": "oscar-academy", "forced_tags": ["tag:oscar-hub-gateway"], "user": {"name": "oscar-hub"}},
    {"id": 4, "name": "oscar-academy", "forced_tags": ["tag:oscar-academy"], "user": {"name": "oscar-academy"}},
]
cmd = (
    'source <(sed -n "/^select_deletable_academy_headscale_nodes()/,/^}/p" "$1"); '
    'printf "GW=%s\\n" "$(select_deletable_academy_headscale_nodes "$2" "oscar-hub-gateway")"; '
    'printf "AC=%s\\n" "$(select_deletable_academy_headscale_nodes "$2" "oscar-academy")"'
)
res = subprocess.run(["bash", "-c", cmd, "_", sys.argv[1], json.dumps(nodes)], capture_output=True, text=True, check=True)
print(res.stdout.strip())
PY
)
[[ $ac_filter_out == $'GW=\nAC=4' ]] || {
    printf 'FAIL: Academy Headscale node filter output unexpected: %s\n' "$ac_filter_out" >&2
    exit 1
}

# Remove Academy and verify complete cleanup
# First verify host-side publish_host_status polls /_academy/api/pool with X-Oscar-Academy-Secret,
# writes bounded zero-PII academyLive into status.json, strips unexpected/PII keys, and omits cleanly on 404.
python3 - "$repo_root/oscar-hub.sh" "$state_a" <<'PY'
import http.server, json, os, pathlib, socketserver, subprocess, sys, threading

hub_sh, state_dir = sys.argv[1:3]
sec_file = pathlib.Path(state_dir) / "secrets" / "academy-secrets" / "academy.txt"
expected_secret = sec_file.read_text(encoding="utf-8").strip()
mode_box = {"status": 200}


class MockAcademyPool(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/_academy/api/pool":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("X-Oscar-Academy-Secret") != expected_secret:
            self.send_response(403)
            self.end_headers()
            return
        if mode_box["status"] != 200:
            self.send_response(mode_box["status"])
            self.end_headers()
            return
        payload = json.dumps({
            "activeSessions": 2,
            "effectiveMaxSessions": 4,
            "configuredMaxSessions": 6,
            "waitingCount": 1,
            "draining": True,
            "drainReason": "Scheduled update",
            "orgSopConfigured": True,
            "version": "4.6.4",
            "traineeUsernames": ["should-never-leak"],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


with socketserver.TCPServer(("127.0.0.1", 0), MockAcademyPool) as srv:
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        env = dict(os.environ)
        env["OSCAR_HUB_STATE_DIR"] = state_dir
        env["OSCAR_HUB_ACADEMY_POOL_URL"] = f"http://127.0.0.1:{port}/_academy/api/pool"
        subprocess.run(["bash", hub_sh, "agent-tick"], env=env, check=True, stdout=subprocess.DEVNULL)
        st = json.loads((pathlib.Path(state_dir) / "console" / "data" / "status.json").read_text(encoding="utf-8"))
        live = st.get("academyLive")
        assert isinstance(live, dict), f"expected academyLive in status.json, got {st}"
        assert live["activeSessions"] == 2
        assert live["effectiveMaxSessions"] == 4
        assert live["configuredMaxSessions"] == 6
        assert live["waitingCount"] == 1
        assert live["draining"] is True
        assert live["drainReason"] == "Scheduled update"
        assert live["orgSopConfigured"] is True
        assert live["version"] == "4.6.4"
        assert "traineeUsernames" not in live, "unexpected/PII field leaked into status.json"

        ac_txt = subprocess.check_output(["bash", hub_sh, "academy-status"], env=env, text=True)
        assert "Live Pool            : 2 / 4 seats" in ac_txt, ac_txt
        assert "1 waiting" in ac_txt, ac_txt
        assert "DRAINING (Scheduled update)" in ac_txt, ac_txt

        # Older proxy returning 404 omits academyLive cleanly
        mode_box["status"] = 404
        subprocess.run(["bash", hub_sh, "agent-tick"], env=env, check=True, stdout=subprocess.DEVNULL)
        st2 = json.loads((pathlib.Path(state_dir) / "console" / "data" / "status.json").read_text(encoding="utf-8"))
        assert "academyLive" not in st2, f"expected academyLive omitted on 404, got {st2}"
    finally:
        srv.shutdown()
PY

# Verify hub-console remains isolated strictly on console_net (NEVER tunnel_net)
# and academy-router attaches strictly to tunnel_net under profiles: [academy-pool] (NEVER console_net or caddy.depends_on)
python3 - "$repo_root/compose.yaml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"(?ms)^  hub-console:\n(.*?)(?=^  [a-z0-9-]+:|\Z)", txt)
assert m, "hub-console service block not found"
block = m.group(1)
assert "console_net" in block, "hub-console must attach to console_net"
assert "tunnel_net" not in block, "hub-console must NEVER attach to tunnel_net"

m_ar = re.search(r"(?ms)^  academy-router:\n(.*?)(?=^  [a-z0-9-]+:|\Z)", txt)
assert m_ar, "academy-router service block not found"
ar_block = m_ar.group(1)
assert "academy-pool" in ar_block, "academy-router must use profiles: academy-pool"
assert "tunnel_net" in ar_block, "academy-router must attach to tunnel_net"
assert "console_net" not in ar_block, "academy-router must NEVER attach to console_net"
assert 'user: "10004:10004"' in ar_block, "academy-router must run as UID/GID 10004"

m_cad = re.search(r"(?ms)^  caddy:\n(.*?)(?=^volumes:|\Z)", txt)
assert m_cad, "caddy service block not found"
assert "academy-router" not in m_cad.group(1), "caddy must NEVER depends_on academy-router"
PY

printf '9b. Testing Multi-Node Load-Aware Sticky Academy Pool (v1->v2 normalization, academy-node-add/list/remove, partial/full drain, router secrets isolation)...\n'
# Write a legacy v1 single-node academy.json (no nodes[]) and verify academy-node-add upgrades cleanly preserving academy.txt
cat >"$state_a/academy.json" <<'EOF'
{
  "enabled": true,
  "slug": "academy",
  "displayName": "OSCAR Academy",
  "mode": "tunnel",
  "nodeName": "oscar-academy",
  "localUpstream": "",
  "hostname": "academy.hub.example.org",
  "url": "https://academy.hub.example.org/",
  "keyExpiresEpoch": 0,
  "maintenanceMode": false,
  "maintenanceReason": "",
  "maintenanceAllowUsers": [],
  "maintenanceUpdatedAt": ""
}
EOF
chmod 0600 "$state_a/academy.json"
v1_orig_secret=$(tr -d '\r\n' <"$state_a/secrets/academy-secrets/academy.txt")

# Reject reserved and site-colliding node names
for bad_node in "academy-router" "oscar-hub-gateway" "oscar-north-gate"; do
    if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-add --node-name "$bad_node" --dry-run >/dev/null 2>&1; then
        printf 'FAIL: academy-node-add must reject invalid/colliding node name: %s\n' "$bad_node" >&2
        exit 1
    fi
done

node2_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-add \
    --node-name oscar-academy-2 \
    --display-name "Academy Node 2" \
    --dry-run)
grep -Fq -- "oscar.sh academy init --mode hub --hub-secret-file" <<<"$node2_out"
grep -Fq -- "oscar.sh academy enable-tunnel" <<<"$node2_out"
grep -Fq -- "--service academy-2" <<<"$node2_out"

# Duplicate node name must be rejected
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-add --node-name oscar-academy-2 --dry-run >/dev/null 2>&1; then
    printf 'FAIL: duplicate academy-node-add must fail\n' >&2
    exit 1
fi

# Verify v1 secret preserved, node 2 dedicated 32-byte secret created, and router runtime files populated safely
[[ $(tr -d '\r\n' <"$state_a/secrets/academy-secrets/academy.txt") == "$v1_orig_secret" ]] || {
    printf 'FAIL: v1->v2 normalization altered primary academy.txt secret\n' >&2
    exit 1
}
assert_file_mode "$state_a/secrets/academy-secrets/node-oscar-academy-2.txt" 600
assert_file_mode "$state_a/tokens/academy-node-oscar-academy-2.key" 600
node2_secret=$(tr -d '\r\n' <"$state_a/secrets/academy-secrets/node-oscar-academy-2.txt")
if [[ ! $node2_secret =~ ^[0-9a-f]{64}$ || $node2_secret == "$v1_orig_secret" ]]; then
    printf 'FAIL: node 2 secret must be a unique 64-char hex string\n' >&2
    exit 1
fi
if grep -Fq -- "$node2_secret" <<<"$node2_out"; then
    printf 'FAIL: academy-node-add leaked raw node secret in stdout\n' >&2
    exit 1
fi

# Verify COMPOSE_PROFILES=academy-pool and academy-router runtime files (never mirrored to console/secrets!)
assert_contains "$state_a/compose.env" "COMPOSE_PROFILES=academy-pool"
assert_file_mode "$state_a/academy-router/pool.json" 440
assert_file_mode "$state_a/academy-router/internal-secret.txt" 440
assert_file_mode "$state_a/academy-router/cookie-key.txt" 440
assert_file_mode "$state_a/academy-router/secrets/oscar-academy.txt" 440
assert_file_mode "$state_a/academy-router/secrets/oscar-academy-2.txt" 440
cmp -s "$state_a/secrets/academy-secrets/academy.txt" "$state_a/academy-router/secrets/oscar-academy.txt"
cmp -s "$state_a/secrets/academy-secrets/node-oscar-academy-2.txt" "$state_a/academy-router/secrets/oscar-academy-2.txt"
for forbidden_console_sec in academy-router-internal-secret.txt academy-router-cookie-key.txt; do
    [[ ! -e "$state_a/console/secrets/$forbidden_console_sec" ]] || {
        printf 'FAIL: %s must NEVER be mirrored into console/secrets\n' "$forbidden_console_sec" >&2
        exit 1
    }
done

# Verify Caddy switched to academy-router:8095 with X-Hub-Academy-Router-Secret snippet and validates cleanly
assert_contains "$state_a/caddy/sites/academy.caddy" "reverse_proxy http://academy-router:8095"
assert_contains "$state_a/caddy/sites/academy.caddy" "import /etc/caddy/site-secrets/academy-router.caddy"
assert_file_mode "$state_a/caddy/site-secrets/academy-router.caddy" 600
assert_contains "$state_a/caddy/site-secrets/academy-router.caddy" 'header_up X-Hub-Academy-Router-Secret "'
router_internal_secret=$(tr -d '\r\n' <"$state_a/secrets/academy-router-internal-secret.txt")
assert_not_contains "$state_a/caddy/sites/academy.caddy" "$router_internal_secret"

if command -v docker >/dev/null 2>&1; then
    # Verify COMPOSE_PROFILES=academy-pool activates academy-router in compose config
    docker compose --project-name oscar-hub-test \
        --env-file "$state_a/compose.env" \
        --file "$repo_root/compose.yaml" \
        config --services | grep -Fxq academy-router
    caddy_tag=$(awk -F= '$1 == "CADDY_VERSION" { print $2 }' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            -v "$state_a/caddy/site-secrets:/etc/caddy/site-secrets:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
    fi
fi

# Re-running add-academy on an existing multi-node pool MUST preserve nodes[1:] instead of clobbering
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-academy \
    --display-name "OSCAR Academy Pooled" \
    --no-mint-key --quiet --dry-run
python3 - "$state_a/academy.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
ids = [n["id"] for n in d.get("nodes", [])]
assert ids == ["oscar-academy", "oscar-academy-2"], f"add-academy clobbered pool nodes: {ids}"
PY

# Verify multi-node parallel publish_host_status aggregation (partial drain vs full drain) + academy-list
python3 - "$repo_root/oscar-hub.sh" "$state_a" <<'PY'
import http.server, json, os, pathlib, socketserver, subprocess, sys, threading

hub_sh, state_dir = sys.argv[1:3]
sec1 = (pathlib.Path(state_dir) / "secrets" / "academy-secrets" / "academy.txt").read_text(encoding="utf-8").strip()
sec2 = (pathlib.Path(state_dir) / "secrets" / "academy-secrets" / "node-oscar-academy-2.txt").read_text(encoding="utf-8").strip()

state1 = {"activeSessions": 2, "effectiveMaxSessions": 4, "configuredMaxSessions": 4, "waitingCount": 0, "draining": True, "drainReason": "Patching Node 1", "orgSopConfigured": True, "version": "4.6.5", "usernames": ["pii-1"]}
state2 = {"activeSessions": 1, "effectiveMaxSessions": 6, "configuredMaxSessions": 6, "waitingCount": 0, "draining": False, "drainReason": "", "orgSopConfigured": False, "version": "4.6.5", "usernames": ["pii-2"]}

def make_handler(expected_secret, payload_ref):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/_academy/api/pool" or self.headers.get("X-Oscar-Academy-Secret") != expected_secret:
                self.send_response(403)
                self.end_headers()
                return
            body = json.dumps(payload_ref).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, fmt, *args):
            pass
    return H

with socketserver.TCPServer(("127.0.0.1", 0), make_handler(sec1, state1)) as s1, \
     socketserver.TCPServer(("127.0.0.1", 0), make_handler(sec2, state2)) as s2:
    t1 = threading.Thread(target=s1.serve_forever, daemon=True)
    t2 = threading.Thread(target=s2.serve_forever, daemon=True)
    t1.start(); t2.start()
    try:
        env = dict(os.environ)
        env["OSCAR_HUB_STATE_DIR"] = state_dir
        env["OSCAR_HUB_ACADEMY_POOL_URLS"] = (
            f"oscar-academy=http://127.0.0.1:{s1.server_address[1]}/_academy/api/pool,"
            f"oscar-academy-2=http://127.0.0.1:{s2.server_address[1]}/_academy/api/pool"
        )
        # 1. Partial drain: Node 1 draining (2/4) + Node 2 open (1/6) -> active=3, effMax=6+2=8, pool draining=False!
        subprocess.run(["bash", hub_sh, "agent-tick"], env=env, check=True, stdout=subprocess.DEVNULL)
        st = json.loads((pathlib.Path(state_dir) / "console" / "data" / "status.json").read_text(encoding="utf-8"))
        live = st["academyLive"]
        assert live["activeSessions"] == 3, live
        assert live["effectiveMaxSessions"] == 8, live
        assert live["configuredMaxSessions"] == 10, live
        assert live["draining"] is False, live
        assert live["totalNodes"] == 2 and live["healthyNodes"] == 2 and live["openNodes"] == 1 and live["drainingNodes"] == 1, live
        assert len(live["nodes"]) == 2
        for ln in live["nodes"]:
            assert "usernames" not in ln

        list_json = json.loads(subprocess.check_output(["bash", hub_sh, "academy-list", "--json"], env=env, text=True))
        assert list_json["pooled"] is True and len(list_json["nodes"]) == 2

        # 2. Full drain: Node 2 also draining -> pool draining=True, effMax=4+6=10
        state2["draining"] = True
        state2["drainReason"] = "Patching Node 2"
        subprocess.run(["bash", hub_sh, "agent-tick"], env=env, check=True, stdout=subprocess.DEVNULL)
        st_full = json.loads((pathlib.Path(state_dir) / "console" / "data" / "status.json").read_text(encoding="utf-8"))
        live_full = st_full["academyLive"]
        assert live_full["draining"] is True, live_full
        assert live_full["openNodes"] == 0 and live_full["drainingNodes"] == 2, live_full
        assert live_full["effectiveMaxSessions"] == 10, live_full
    finally:
        s1.shutdown(); s2.shutdown()
PY

# Verify L-11 multi-node expired enrollment key pruning by agent-tick
python3 - "$state_a/academy.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
for n in d.get("nodes", []):
    if n.get("id") == "oscar-academy-2":
        n["keyExpiresEpoch"] = 1000
with open(p, "w", encoding="utf-8") as fh:
    json.dump(d, fh, indent=2)
PY
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" agent-tick >/dev/null 2>&1
[[ ! -e "$state_a/tokens/academy-node-oscar-academy-2.key" ]] || {
    printf 'FAIL: L-11 expired academy-node-oscar-academy-2.key was not pruned by agent-tick\n' >&2
    exit 1
}

# Verify backup excludes ./academy-router and restore regenerates it cleanly
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" backup >/dev/null
pool_backups=("$state_a/backups"/oscar-hub-backup-*.tar.gz.enc)
pool_backup=${pool_backups[${#pool_backups[@]}-1]}
pool_dec="$tmp_root/pool-dec-verify"
mkdir -p "$pool_dec"
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
    -in "$pool_backup" -out "$pool_dec/bundle.tar.gz" -pass "file:$state_a/secrets/hub-backup-key.txt"
tar -xzf "$pool_dec/bundle.tar.gz" -C "$pool_dec"
if tar -tzf "$pool_dec/state.tar.gz" | grep -Eq '^\./(academy-router|\.academy-router-staging)(/|$)'; then
    printf 'FAIL: backup state.tar.gz must exclude ./academy-router\n' >&2
    exit 1
fi
OSCAR_HUB_STATE_DIR="$state_a" OSCAR_HUB_RESTORE_SKIP_DOCKER=1 \
    bash "$repo_root/oscar-hub.sh" restore "$pool_backup" --no-safety-backup >/dev/null
[[ -s "$state_a/academy-router/pool.json" ]] || {
    printf 'FAIL: restore did not regenerate state/academy-router/pool.json\n' >&2
    exit 1
}

# Remove node 2 -> drops cleanly back to single-node direct Caddy routing, clears COMPOSE_PROFILES & state/academy-router
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-remove oscar-academy-2 --yes --dry-run >/dev/null
[[ ! -e "$state_a/academy-router" && ! -e "$state_a/secrets/academy-secrets/node-oscar-academy-2.txt" \
    && ! -e "$state_a/caddy/site-secrets/academy-router.caddy" ]] || {
    printf 'FAIL: academy-node-remove back to 1 node left residual router or node-2 files\n' >&2
    exit 1
}
assert_not_contains "$state_a/compose.env" "COMPOSE_PROFILES=academy-pool"
assert_contains "$state_a/caddy/sites/academy.caddy" "reverse_proxy http://oscar-academy.oscar.internal:18445"
assert_contains "$state_a/caddy/sites/academy.caddy" "import /etc/caddy/site-secrets/academy.caddy"

# Removing the last remaining node MUST fail and direct operator to remove-academy
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-remove oscar-academy --yes --dry-run >/dev/null 2>&1; then
    printf 'FAIL: academy-node-remove must refuse to remove the last remaining node\n' >&2
    exit 1
fi

# Verify academy-node-add --json works cleanly (and produces valid JSON without raw secrets)
node3_json=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-node-add \
    --node-name oscar-academy-3 --local-upstream 198.51.100.26:18445 --json --dry-run)
python3 - "$node3_json" "$state_a/secrets/academy-secrets/node-oscar-academy-3.txt" <<'PY'
import json, pathlib, sys
d = json.loads(sys.argv[1])
sec = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip()
assert d["added"] is True and d["id"] == "oscar-academy-3" and d["pooled"] is True and d["totalNodes"] == 2, d
assert sec not in sys.argv[1], "academy-node-add --json leaked raw secret"
PY

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" remove-academy --dry-run >/dev/null
[[ ! -e "$state_a/academy.json" \
    && ! -e "$state_a/console/meta/academy.json" \
    && ! -e "$state_a/academy-router" \
    && ! -e "$state_a/caddy/sites/academy.caddy" \
    && ! -e "$state_a/caddy/site-secrets/academy.caddy" \
    && ! -e "$state_a/caddy/site-secrets/academy-router.caddy" \
    && ! -e "$state_a/secrets/academy-secrets/academy.txt" \
    && ! -e "$state_a/secrets/academy-secrets/node-oscar-academy-3.txt" \
    && ! -e "$state_a/console/secrets/academy-secrets/academy.txt" \
    && ! -e "$state_a/tokens/academy.key" ]] || {
    printf 'FAIL: remove-academy left residual metadata, caddy, secret, or key files\n' >&2
    exit 1
}
assert_not_contains "$state_a/portal/index.html" "OSCAR Academy (Personal Isolated Sandbox)"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" academy-status | grep -Fq 'OSCAR Academy Status : disabled'

printf '10. Verifying opt-in per-site OSCAR-MIKE @mobile_ingest L7 route isolation...\n'
# Default sites must NOT expose @mobile_ingest
assert_not_contains "$state_a/caddy/sites/north-gate.caddy" "@mobile_ingest"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" mobile-ingest status north-gate | grep -Fq 'MOBILE INGEST OFF'

# Enabling mobile-ingest adds strict L7 regex route, strips SSO/tunnel headers, and survives maintenance toggles
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" mobile-ingest on north-gate --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" mobile-ingest status north-gate | grep -Fq 'MOBILE INGEST ON'
assert_contains "$state_a/caddy/sites/north-gate.caddy" "@mobile_ingest {"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "path_regexp mobile_path ^/sensorhub/buckets/mobile/"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "max_size 18MB"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "header_up -Cookie"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "header_down -Set-Cookie"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "header_up -X-Authentik-*"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "header_up -X-Oscar-Tunnel-Secret"

# Maintenance toggle preserves MOBILE_INGEST_ENABLED and guards @mobile_ingest with 503 JSON
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance on north-gate --reason "Drill" --dry-run >/dev/null
assert_contains "$state_a/caddy/sites/north-gate.caddy" "@mobile_ingest {"
assert_contains "$state_a/caddy/sites/north-gate.caddy" '"status": "maintenance"'
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    caddy_tag=$(awk -F= '/^CADDY_VERSION=/{print $2}' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e HUB_DOMAIN=hub.example.test \
            -e ACME_EMAIL=admin@hub.example.test \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            -v "$state_a/caddy/site-secrets:/etc/caddy/site-secrets:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
    fi
fi
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance off north-gate --dry-run >/dev/null
assert_contains "$state_a/caddy/sites/north-gate.caddy" "@mobile_ingest {"

# Disabling mobile-ingest cleanly removes @mobile_ingest
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" mobile-ingest off north-gate --dry-run >/dev/null
assert_not_contains "$state_a/caddy/sites/north-gate.caddy" "@mobile_ingest"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" mobile-ingest status north-gate | grep -Fq 'MOBILE INGEST OFF'

# Verify separate *_DIGEST pins are written to compose.env without polluting portal HTML version badges
assert_contains "$state_a/compose.env" "HEADSCALE_DIGEST=sha256:"
assert_contains "$state_a/compose.env" "POSTGRES_DIGEST=sha256:"
assert_contains "$state_a/compose.env" "PYTHON_DIGEST=sha256:"
assert_contains "$state_a/compose.env" "GOLANG_DIGEST=sha256:"
assert_not_contains "$state_a/portal/index.html" "@sha256:"
assert_contains "$repo_root/oscar-hub.sh" "chmod 0644 /etc/apt/sources.list.d/docker.list"

printf '11. Running Hub Control Center & Breaking-Change Guard Python unit tests...\n'
python3 -m unittest discover -s "$repo_root/tests" -p 'test_*.py' -v

printf 'PASS: All oscar-federation-hub contract and security tests succeeded.\n'
