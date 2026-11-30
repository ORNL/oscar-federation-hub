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
assert_file_mode "$state_a/secrets/oscar-tunnel-shared-secret.txt" 600
assert_file_mode "$state_a/secrets/authentik-api-token.txt" 600
assert_file_mode "$state_a/secrets/hub-console-internal-secret.txt" 600

assert_contains "$state_a/headscale/config/config.yaml" "server_url: https://vpn.hub.example.org"
assert_contains "$state_a/headscale/config/config.yaml" "ipv4: 198.51.100.10"
assert_contains "$state_a/headscale/config/config.yaml" "override_local_dns: false"
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-hub-gateway"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-site:443"'
assert_contains "$state_a/headscale/config/acl.hujson" '"tag:oscar-site:18444"'

assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-admins"
assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-operators"
assert_contains "$state_a/rendered/oscar-federation.yaml" "name: oscar-viewers"
assert_contains "$state_a/rendered/oscar-federation.yaml" "mode: forward_domain"
assert_contains "$state_a/rendered/oscar-federation.yaml" "cookie_domain: \"hub.example.org\""
assert_contains "$state_a/rendered/oscar-federation.yaml" "managed: goauthentik.io/outposts/embedded"
assert_contains "$state_a/rendered/oscar-federation.yaml" 'https://[a-z0-9-]+\.hub\.example\.org/login/oidc/callback'

assert_contains "$state_a/caddy/Caddyfile" "vpn.hub.example.org"
assert_contains "$state_a/caddy/Caddyfile" "auth.hub.example.org"
assert_contains "$state_a/caddy/Caddyfile" "uri /outpost.goauthentik.io/auth/caddy"
assert_contains "$state_a/caddy/Caddyfile" "request_header -X-Oscar-Tunnel-Secret"
assert_contains "$state_a/caddy/Caddyfile" "request_header -X-Hub-Internal-Secret"
assert_contains "$state_a/caddy/Caddyfile" "reverse_proxy http://hub-console:8090"

printf '2. Testing add-site, portal rendering, invite-user, status, upgrade, and remove-site...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site north-gate \
    --display-name "North Gate Portal" \
    --expire-in 24h \
    --dry-run >/dev/null

assert_file_mode "$state_a/sites/north-gate.env" 600
assert_file_mode "$state_a/tokens/north-gate.key" 600
assert_contains "$state_a/caddy/sites/north-gate.caddy" "north-gate.hub.example.org"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "north-gate-sandbox.hub.example.org"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "network_proxy url socks5://hub-tailscale:1055"
# shellcheck disable=SC2016
assert_contains "$state_a/caddy/sites/north-gate.caddy" 'header_up X-Oscar-Tunnel-Secret "{$OSCAR_TUNNEL_SHARED_SECRET}"'
assert_contains "$state_a/caddy/sites/north-gate.caddy" "oscar-north-gate.oscar.internal:443"
assert_contains "$state_a/caddy/sites/north-gate.caddy" "oscar-north-gate.oscar.internal:18444"
assert_contains "$state_a/portal/index.html" "North Gate Portal"
assert_contains "$state_a/portal/index.html" "https://north-gate.hub.example.org/video-guides/index.html#34-start-training-sandbox-and-academy"

# Ensure no raw secret value leaks into site .caddy files
raw_secret=$(tr -d '\r\n' <"$state_a/secrets/oscar-tunnel-shared-secret.txt")
if grep -Fq -- "$raw_secret" "$state_a/caddy/sites/north-gate.caddy"; then
    printf 'FAIL: raw tunnel secret leaked into north-gate.caddy\n' >&2
    exit 1
fi

if command -v docker >/dev/null 2>&1; then
    printf '3. Validating Docker Compose schema, Caddyfile syntax, and Headscale config...\n'
    docker compose --project-name oscar-hub-test \
        --env-file "$state_a/compose.env" \
        --file "$repo_root/compose.yaml" \
        config -q

    # Validate rendered Caddyfile + site snippets directly with official pinned Caddy image
    # (Skip only if image pull is unavailable in offline test environments)
    caddy_tag=$(awk -F= '$1 == "CADDY_VERSION" { print $2 }' "$repo_root/versions.env")
    if docker image inspect "docker.io/library/caddy:${caddy_tag}" >/dev/null 2>&1; then
        docker run --rm \
            -e OSCAR_TUNNEL_SHARED_SECRET=test-secret-placeholder-value \
            -e HUB_CONSOLE_INTERNAL_SECRET=test-console-secret-placeholder \
            -v "$state_a/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
            -v "$state_a/caddy/sites:/etc/caddy/sites:ro" \
            "docker.io/library/caddy:${caddy_tag}" \
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
    fi
fi

invite_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user j.rivera \
    --email j.rivera@example.org \
    --group oscar-operators \
    --name "Jordan Rivera" \
    --dry-run)
grep -Fq -- "https://auth.hub.example.org/if/flow/oscar-passkey-onboarding/" <<<"$invite_out"
grep -Fq -- "https://north-gate.hub.example.org/video-guides/index.html#34-start-training-sandbox-and-academy" <<<"$invite_out"

status_out=$(OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" status)
grep -Fq -- "https://north-gate.hub.example.org" <<<"$status_out"
grep -Fq -- "https://north-gate-sandbox.hub.example.org" <<<"$status_out"

OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" apply-acl --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" upgrade --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" remove-site north-gate --dry-run >/dev/null
[[ ! -e "$state_a/sites/north-gate.env" && ! -e "$state_a/caddy/sites/north-gate.caddy" && ! -e "$state_a/tokens/north-gate.key" ]] || {
    printf 'FAIL: remove-site left residual site, caddy, or key files\n' >&2
    exit 1
}

printf '4. Testing input validation fail-closed behavior...\n'
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site "../bad" --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invalid site slug should have been rejected\n' >&2
    exit 1
fi
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" invite-user jsmith --email jsmith@example.org --group root --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invalid group should have been rejected\n' >&2
    exit 1
fi
if OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site test-site --expire-in 90days --dry-run >/dev/null 2>&1; then
    printf 'FAIL: invalid Headscale expiration format should have been rejected\n' >&2
    exit 1
fi

printf '4b. Verifying per-site Maintenance / Testing Mode CLI & Caddyfile rendering...\n'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" add-site north-gate --display-name "North Gate Portal" --dry-run >/dev/null
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance on north-gate \
    --reason "Automated regression testing in progress" --allow-users "tyroneharris" --dry-run >/dev/null
grep -q 'MAINTENANCE_MODE=true' "$state_a/sites/north-gate.env"
grep -q '@maintenance_page_blocked' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'authentik Admins' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'Automated regression testing in progress' "$state_a/caddy/sites/north-gate.caddy"
grep -q 'X-Oscar-Maintenance-Bypass' "$state_a/caddy/sites/north-gate.caddy"
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance status north-gate | grep -q 'MAINTENANCE ON'
OSCAR_HUB_STATE_DIR="$state_a" bash "$repo_root/oscar-hub.sh" maintenance off north-gate --dry-run >/dev/null
grep -q 'MAINTENANCE_MODE=false' "$state_a/sites/north-gate.env"
if grep -q '@maintenance_page_blocked' "$state_a/caddy/sites/north-gate.caddy"; then
    printf 'FAIL: maintenance guard should be removed when maintenance mode is OFF\n' >&2
    exit 1
fi

printf '5. Running Hub Control Center & Breaking-Change Guard Python unit tests...\n'
python3 -m unittest discover -s "$repo_root/tests" -p 'test_*.py' -v

printf 'PASS: All oscar-federation-hub contract tests succeeded.\n'
