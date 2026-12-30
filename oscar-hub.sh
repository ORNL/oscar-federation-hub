#!/usr/bin/env bash
# ==============================================================================
# OSCAR Federation Hub CLI
# Self-hosted Zero-Trust Network Access (ZTNA) stack built with Docker Compose:
#   - Headscale (WireGuard mesh VPN control plane + embedded DERP relay)
#   - Caddy (automatic HTTPS via HTTP-01 + reverse proxy)
#   - Authentik (central OIDC, WebAuthn Passkeys & domain forward-auth)
#   - Hub Control Center (unprivileged Web UI for Sites, Users, Updates & Backups)
# ==============================================================================
set -Eeuo pipefail

umask 077

script_path=${BASH_SOURCE[0]}
case $script_path in */*) script_parent=${script_path%/*} ;; *) script_parent=. ;; esac
repo_root=$(CDPATH='' cd -- "$script_parent" && pwd -P)

versions_file="$repo_root/versions.env"
state_dir="${OSCAR_HUB_STATE_DIR:-$repo_root/state}"
secrets_dir="$state_dir/secrets"
site_tunnel_secrets_dir="$secrets_dir/site-tunnel-secrets"
academy_secrets_dir="$secrets_dir/academy-secrets"
tokens_dir="$state_dir/tokens"
rendered_dir="$state_dir/rendered"
sites_dir="$state_dir/sites"
academy_file="$state_dir/academy.json"
backups_dir="$state_dir/backups"
headscale_cfg_dir="$state_dir/headscale/config"
caddy_dir="$state_dir/caddy"
caddy_sites_dir="$caddy_dir/sites"
caddy_site_secrets_dir="$caddy_dir/site-secrets"
portal_dir="$state_dir/portal"
ts_state_dir="$state_dir/tailscale-state"
console_dir="$state_dir/console"
console_staging_dir="$console_dir/.staging"
console_data_dir="$console_dir/data"
console_jobs_dir="$console_data_dir/jobs"
console_queue_dir="$console_data_dir/queue"
console_meta_dir="$console_dir/meta"
console_secrets_dir="$console_dir/secrets"
academy_router_dir="$state_dir/academy-router"
academy_router_staging_dir="$state_dir/.academy-router-staging"
config_file="$state_dir/hub.env"
compose_env_file="$state_dir/compose.env"
systemd_dir="${OSCAR_HUB_SYSTEMD_DIR:-/etc/systemd/system}"

LAST_BACKUP_ARCHIVE=""
_CLEANUP_PATHS=()

_cleanup_temp_paths() {
    local p
    if ((${#_CLEANUP_PATHS[@]} > 0)); then
        for p in "${_CLEANUP_PATHS[@]}"; do
            [[ -n $p ]] && rm -rf -- "$p" 2>/dev/null || true
        done
    fi
}
trap '_cleanup_temp_paths' EXIT

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '==> %s\n' "$*"
}

valid_dns_name() {
    local value=$1
    [[ $value =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && $value == *.* && $value != *..* ]]
}

is_core_reserved_slug() {
    local value=$1
    case $value in
        hub-gateway|oscar-hub-gateway|auth|vpn|portal|console|api|www|admin|headscale|authentik|caddy|sandbox|academy-router|status|healthz|metrics|*-sandbox|oscar-hub-*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_reserved_slug() {
    local value=$1
    if [[ $value == "academy" ]] || is_core_reserved_slug "$value"; then
        return 0
    fi
    return 1
}

valid_slug() {
    local value=$1
    [[ $value =~ ^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$ ]] && ! is_reserved_slug "$value"
}

valid_academy_slug() {
    local value=$1
    [[ $value =~ ^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$ ]] && ! is_core_reserved_slug "$value"
}

valid_academy_node_name() {
    local value=$1
    [[ $value =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
        && [[ $value != "oscar-hub-gateway" && $value != "hub-gateway" && $value != "academy-router" ]]
}

valid_local_upstream() {
    local value=$1
    python3 - "$value" <<'PY'
import ipaddress, re, sys

val = sys.argv[1].strip()
if not val or any(ch in val for ch in ' \t\r\n"\'`{};/?#@\\'):
    sys.exit(1)
m = re.fullmatch(r'(\[[0-9A-Fa-f:]+\]|[^:]+):([0-9]{1,5})', val)
if not m:
    sys.exit(1)
host, port_str = m.group(1), m.group(2)
if port_str.startswith("0"):
    sys.exit(1)
port = int(port_str)
if port < 1 or port > 65535:
    sys.exit(1)

blocked_hosts = {
    "headscale",
    "authentik-server",
    "authentik-worker",
    "authentik-postgres",
    "hub-console",
    "hub-tailscale",
    "caddy",
    "academy-router",
    "169.254.169.254",
    "metadata.google.internal",
}
host_clean = host.lower().rstrip(".")
if host_clean in blocked_hosts:
    sys.exit(1)

if host_clean in ("localhost", "127.0.0.1", "[::1]") and port in (2019, 8095):
    sys.exit(1)

if host.startswith("[") and host.endswith("]"):
    try:
        ip = ipaddress.IPv6Address(host[1:-1])
        if ip.is_loopback and port in (2019, 8095):
            sys.exit(1)
    except ValueError:
        sys.exit(1)
else:
    try:
        ip = ipaddress.IPv4Address(host)
        if str(ip) == "169.254.169.254" or (ip.is_loopback and port in (2019, 8095)):
            sys.exit(1)
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', host) or ".." in host:
            sys.exit(1)
PY
}

get_configured_academy_slug() {
    [[ -f $academy_file && ! -L $academy_file ]] || return 0
    python3 - "$academy_file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
    if isinstance(d, dict) and d.get("enabled"):
        slug = str(d.get("slug") or "").strip().lower()
        if slug:
            print(slug)
except Exception:
    pass
PY
}

get_academy_node_count() {
    if [[ ! -f $academy_file || -L $academy_file ]]; then
        printf '0'
        return 0
    fi
    python3 - "$academy_file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
    if not isinstance(d, dict) or not d.get("enabled"):
        print(0)
        raise SystemExit(0)
    nodes = d.get("nodes")
    if isinstance(nodes, list) and len(nodes) > 0:
        print(sum(1 for n in nodes if isinstance(n, dict)))
    else:
        print(1)
except Exception:
    print(0)
PY
}

valid_job_id() {
    local value=$1
    [[ $value =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ && $value != *..* ]]
}

valid_display_name() {
    local value=$1 allow_quotes=${2:-false}
    python3 - "$value" "$allow_quotes" <<'PY'
import sys
val, allow_q = sys.argv[1], sys.argv[2] == "true"
if len(val) > 100:
    sys.exit(1)
if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
    sys.exit(1)
if not allow_q and '"' in val:
    sys.exit(1)
PY
}

valid_username() {
    local value=$1
    [[ $value =~ ^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$ ]]
}

valid_email() {
    local value=$1
    [[ $value =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]
}

valid_ipv4() {
    local value=$1
    [[ $value =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

valid_hs_expiration() {
    local value=$1
    [[ $value =~ ^[1-9][0-9]*(m|h|d)$ ]]
}

hs_expiration_to_seconds() {
    local value=$1 num unit
    num=${value%?}
    unit=${value: -1}
    case $unit in
        m) printf '%s' $((num * 60)) ;;
        h) printf '%s' $((num * 3600)) ;;
        d) printf '%s' $((num * 86400)) ;;
        *) printf '86400' ;;
    esac
}

verify_repo_ownership_when_root() {
    if [[ $(id -u) -ne 0 && ${OSCAR_HUB_VERIFY_REPO_OWNERSHIP_FORCE:-0} != 1 ]]; then
        return 0
    fi
    python3 - "$repo_root" <<'PY' || fail "Security guard: $repo_root must be owned by root:root and not group/world-writable before running privileged Hub operations (fix with: sudo chown -R root:root '$repo_root' && sudo chmod -R go-w '$repo_root')."
import os, stat, sys
root = sys.argv[1]
required = [
    root,
    os.path.join(root, "oscar-hub.sh"),
    os.path.join(root, "compose.yaml"),
    os.path.join(root, "versions.env"),
    os.path.join(root, "console", "compatibility.py"),
    os.path.join(root, "academy-router"),
    os.path.join(root, "academy-router", "Dockerfile"),
    os.path.join(root, "academy-router", "main.go"),
    os.path.join(root, "templates"),
    os.path.join(root, "blueprints"),
]
for path in required:
    try:
        st = os.lstat(path)
    except OSError:
        sys.exit(1)
    if stat.S_ISLNK(st.st_mode):
        sys.exit(1)
    if st.st_uid != 0:
        sys.exit(1)
    if st.st_mode & 0o022:
        sys.exit(1)
PY
}

# Atomically write stdin bytes into target_dir/filename via root-owned 0700 staging dir
# using O_NOFOLLOW + O_DIRECTORY + fchmod + fchown + renameat (immune to symlink races).
safe_atomic_write_console_file() {
    local target_dir=$1 filename=$2 mode_octal=$3 owner_uid=$4 owner_gid=$5
    mkdir -p "$console_dir" "$console_staging_dir" "$target_dir"
    chmod 0700 "$console_staging_dir"
    if [[ $(id -u) -eq 0 ]]; then
        chown -h 0:0 "$console_staging_dir"
    fi
    python3 -c '
import os, re, secrets, stat, sys

console_dir, stage_dir, target_dir, filename, mode_str, uid_str, gid_str = sys.argv[1:8]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", filename) or ".." in filename:
    sys.exit(f"Unsafe target filename: {filename}")
mode = int(mode_str, 8)
uid = int(uid_str)
gid = int(gid_str)
data = sys.stdin.buffer.read()

def open_dir_nofollow(base: str, rel_parts: list[str]) -> int:
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in rel_parts:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

# Verify stage_dir and target_dir are real directories under console_dir with no symlinks.
rel_stage = os.path.relpath(stage_dir, console_dir)
rel_target = os.path.relpath(target_dir, console_dir)
if rel_stage.startswith("..") or rel_target.startswith(".."):
    sys.exit("Target directory escapes console_dir")
stage_parts = [] if rel_stage == "." else [p for p in rel_stage.split(os.sep) if p and p != "."]
target_parts = [] if rel_target == "." else [p for p in rel_target.split(os.sep) if p and p != "."]

stage_fd = open_dir_nofollow(console_dir, stage_parts)
target_fd = -1
tmp_name = f".stage-{os.getpid()}-{secrets.token_hex(8)}.tmp"
fd = -1
try:
    st_stage = os.fstat(stage_fd)
    if os.geteuid() == 0 and (st_stage.st_uid != 0 or (st_stage.st_mode & 0o077)):
        sys.exit("Staging directory must be root-owned 0700")
    target_fd = open_dir_nofollow(console_dir, target_parts)
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
    finally:
        os.close(fd)
        fd = -1
    # Atomically replace target entry (renameat never follows a symlink at dst)
    os.replace(tmp_name, filename, src_dir_fd=stage_fd, dst_dir_fd=target_fd)
except Exception:
    try:
        os.unlink(tmp_name, dir_fd=stage_fd)
    except OSError:
        pass
    raise
finally:
    if target_fd >= 0:
        os.close(target_fd)
    os.close(stage_fd)
' "$console_dir" "$console_staging_dir" "$target_dir" "$filename" "$mode_octal" "$owner_uid" "$owner_gid"
}

validate_tar_archive() {
    local archive_path=$1 mode=${2:-state}
    python3 - "$archive_path" "$mode" <<'PY' || fail "Backup archive failed security validation ($mode): $archive_path"
import pathlib, sys, tarfile

archive_path, mode = sys.argv[1:3]
allowed_outer = {".", "state.tar.gz", "authentik.sql", "headscale-data.tar.gz"}
max_members = 50000

with tarfile.open(archive_path, "r:*") as tf:
    count = 0
    for member in tf.getmembers():
        count += 1
        if count > max_members:
            sys.exit("Archive exceeds maximum allowed entry count")
        name = member.name
        if not name or "\x00" in name or "\\" in name:
            sys.exit(f"Invalid archive member name: {name!r}")
        if name.startswith("/"):
            sys.exit(f"Absolute path rejected in archive: {name!r}")
        parts = pathlib.PurePosixPath(name).parts
        if ".." in parts:
            sys.exit(f"Path traversal rejected in archive: {name!r}")
        if member.issym() or member.islnk():
            sys.exit(f"Link entry rejected in archive: {name!r}")
        if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
            sys.exit(f"Device/FIFO entry rejected in archive: {name!r}")
        if not (member.isreg() or member.isdir()):
            sys.exit(f"Unsupported member type rejected in archive: {name!r}")
        if mode == "outer":
            norm = name.lstrip("./") or "."
            if norm not in allowed_outer:
                sys.exit(f"Unexpected outer archive entry: {name!r}")
            if norm != "." and not member.isreg():
                sys.exit(f"Outer archive entry must be a regular file: {name!r}")
PY
}

# Safely extract a pre-validated tar archive into dest_dir using O_DIRECTORY|O_NOFOLLOW
# directory traversal and atomic O_EXCL|O_NOFOLLOW temp-file replacement (never preserves
# untrusted archive uid/gid/mode and never follows symlinks on dirs or leaf files).
safe_extract_tar_archive() {
    local archive_path=$1 dest_dir=$2 mode=${3:-state}
    python3 - "$archive_path" "$dest_dir" "$mode" <<'PY' || fail "Safe archive extraction failed ($mode): $archive_path"
import errno, os, pathlib, secrets, shutil, stat, sys, tarfile

archive_path, dest_dir, mode = sys.argv[1:4]
skip_roots = {"backups", "console", "academy-router", ".academy-router-staging"} if mode == "state" else set()
allowed_outer = {".", "state.tar.gz", "authentik.sql", "headscale-data.tar.gz"}

root_fd = os.open(dest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

def ensure_dir_chain(parts: list[str]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                nxt_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
                nxt_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    sys.exit(f"Refusing to traverse symlink or non-directory at {part!r}")
                raise
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise

try:
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            if not name or "\x00" in name or "\\" in name or name.startswith("/"):
                sys.exit(f"Invalid archive member name: {name!r}")
            parts = [p for p in pathlib.PurePosixPath(name).parts if p not in ("", ".")]
            if ".." in parts:
                sys.exit(f"Path traversal rejected: {name!r}")
            if member.issym() or member.islnk() or not (member.isreg() or member.isdir()):
                sys.exit(f"Unsafe archive entry rejected: {name!r}")
            if not parts:
                continue
            if mode == "outer" and "/".join(parts) not in allowed_outer:
                sys.exit(f"Unexpected outer archive entry: {name!r}")
            if parts[0] in skip_roots:
                continue

            if member.isdir():
                dfd = ensure_dir_chain(parts)
                os.close(dfd)
                continue

            parent_fd = ensure_dir_chain(parts[:-1])
            leaf = parts[-1]
            tmp_name = f".restore-{os.getpid()}-{secrets.token_hex(6)}.tmp"
            try:
                # Reject pre-existing symlink at destination before replacing
                try:
                    lst = os.lstat(leaf, dir_fd=parent_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        sys.exit(f"Refusing to overwrite symlink at {'/'.join(parts)!r}")
                except FileNotFoundError:
                    pass
                src = tf.extractfile(member)
                if src is None:
                    sys.exit(f"Unable to read regular file member: {name!r}")
                wfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
                try:
                    with os.fdopen(wfd, "wb") as dst_fh:
                        wfd = -1
                        shutil.copyfileobj(src, dst_fh, length=65536)
                        dst_fh.flush()
                        os.fsync(dst_fh.fileno())
                finally:
                    if wfd >= 0:
                        os.close(wfd)
                os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            except Exception:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
            finally:
                os.close(parent_fd)
finally:
    os.close(root_fd)
PY
}

random_hex() {
    local bytes=${1:-24}
    od -An -N"$bytes" -tx1 /dev/urandom | tr -d ' \n'
}

read_kv() {
    local file=$1 key=$2
    [[ -f $file ]] || return 0
    awk -F= -v k="$key" '$1 == k { print substr($0, index($0, "=") + 1); exit }' "$file"
}

escape_sed_replacement() {
    printf '%s' "$1" | sed -e 's/[\/&\\]/\\&/g'
}

escape_html() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

load_versions() {
    [[ -f $versions_file ]] || fail "Missing versions file: $versions_file"
    HEADSCALE_VERSION=$(read_kv "$versions_file" HEADSCALE_VERSION)
    HEADSCALE_DIGEST=$(read_kv "$versions_file" HEADSCALE_DIGEST)
    TAILSCALE_VERSION=$(read_kv "$versions_file" TAILSCALE_VERSION)
    TAILSCALE_DIGEST=$(read_kv "$versions_file" TAILSCALE_DIGEST)
    CADDY_VERSION=$(read_kv "$versions_file" CADDY_VERSION)
    CADDY_DIGEST=$(read_kv "$versions_file" CADDY_DIGEST)
    AUTHENTIK_VERSION=$(read_kv "$versions_file" AUTHENTIK_VERSION)
    AUTHENTIK_DIGEST=$(read_kv "$versions_file" AUTHENTIK_DIGEST)
    POSTGRES_VERSION=$(read_kv "$versions_file" POSTGRES_VERSION)
    POSTGRES_DIGEST=$(read_kv "$versions_file" POSTGRES_DIGEST)
    PYTHON_VERSION=$(read_kv "$versions_file" PYTHON_VERSION)
    PYTHON_DIGEST=$(read_kv "$versions_file" PYTHON_DIGEST)
    [[ -n $PYTHON_VERSION ]] || PYTHON_VERSION="3.12-alpine"
    GOLANG_VERSION=$(read_kv "$versions_file" GOLANG_VERSION)
    GOLANG_DIGEST=$(read_kv "$versions_file" GOLANG_DIGEST)
    [[ -n $GOLANG_VERSION ]] || GOLANG_VERSION="1.27-alpine"
    export HEADSCALE_VERSION HEADSCALE_DIGEST TAILSCALE_VERSION TAILSCALE_DIGEST \
        CADDY_VERSION CADDY_DIGEST AUTHENTIK_VERSION AUTHENTIK_DIGEST \
        POSTGRES_VERSION POSTGRES_DIGEST PYTHON_VERSION PYTHON_DIGEST \
        GOLANG_VERSION GOLANG_DIGEST
}

postgres_image_ref() {
    if [[ -n ${POSTGRES_DIGEST:-} ]]; then
        printf 'docker.io/library/postgres:%s@%s' "$POSTGRES_VERSION" "$POSTGRES_DIGEST"
    else
        printf 'docker.io/library/postgres:%s' "$POSTGRES_VERSION"
    fi
}

require_initialized() {
    [[ -f $config_file ]] || fail "Hub is not initialized yet. Run: sudo ./oscar-hub.sh init --domain <hub.example.org>"
}

ensure_secret_file() {
    local path=$1 bytes=${2:-24}
    if [[ -L $path ]]; then
        fail "Refusing to use symlink secret path: $path"
    fi
    if [[ -f $path ]]; then
        tr -d '\r\n' <"$path"
    else
        local val
        val=$(random_hex "$bytes")
        printf '%s\n' "$val" >"$path"
        chmod 0600 "$path"
        printf '%s' "$val"
    fi
}

run_compose() {
    docker compose \
        --project-name oscar-hub \
        --env-file "$compose_env_file" \
        --file "$repo_root/compose.yaml" \
        "$@"
}

sync_console_runtime_files() {
    local check_dir
    for check_dir in \
        "$console_dir" "$console_staging_dir" "$console_data_dir" \
        "$console_jobs_dir" "$console_queue_dir" "$console_meta_dir" \
        "$console_meta_dir/sites" "$console_secrets_dir" \
        "$console_secrets_dir/site-tunnel-secrets" \
        "$console_secrets_dir/academy-secrets" "$backups_dir"; do
        [[ ! -L $check_dir ]] || fail "Refusing to operate on symlink directory: $check_dir"
    done

    mkdir -p "$console_dir" "$console_staging_dir" "$console_data_dir" \
        "$console_jobs_dir" "$console_queue_dir" "$console_meta_dir/sites" \
        "$console_secrets_dir/site-tunnel-secrets" "$console_secrets_dir/academy-secrets" "$backups_dir"

    chmod 0700 "$console_staging_dir"
    # Ensure owner-writable before refreshing mirrored read-only directories (important for non-root tests)
    chmod 0750 "$console_dir" "$console_meta_dir" "$console_meta_dir/sites" "$console_data_dir" \
        "$console_secrets_dir" "$console_secrets_dir/site-tunnel-secrets" \
        "$console_secrets_dir/academy-secrets" "$backups_dir"

    # Mirror registered site metadata for unprivileged hub-console (group 10003 read-only)
    # while preserving strict 0600 root:root permissions on state/sites/*.env.
    if [[ -f $config_file && ! -L $config_file ]]; then
        safe_atomic_write_console_file "$console_meta_dir" "hub.env" 0440 0 10003 <"$config_file"
    fi

    if [[ -f $academy_file && ! -L $academy_file ]]; then
        safe_atomic_write_console_file "$console_meta_dir" "academy.json" 0440 0 10003 <"$academy_file"
    else
        rm -f -- "$console_meta_dir/academy.json"
    fi

    rm -f -- "$console_meta_dir/sites"/*.env
    local site_file sbase
    for site_file in "$sites_dir"/*.env; do
        [[ -f $site_file && ! -L $site_file ]] || continue
        sbase=$(basename -- "$site_file")
        safe_atomic_write_console_file "$console_meta_dir/sites" "$sbase" 0440 0 10003 <"$site_file"
    done

    # Mirror ONLY the minimal secrets needed by hub-console (least privilege: Postgres password,
    # Authentik secret key, bootstrap password, WireGuard auth key, and backup encryption key
    # are NEVER mounted into hub-console).
    # If a dedicated least-privilege service-account token exists at
    # state/secrets/console-authentik-api-token.txt, prefer it over the bootstrap token.
    if [[ -s "$secrets_dir/console-authentik-api-token.txt" && ! -L "$secrets_dir/console-authentik-api-token.txt" ]]; then
        safe_atomic_write_console_file "$console_secrets_dir" "authentik-api-token.txt" 0440 0 10003 <"$secrets_dir/console-authentik-api-token.txt"
    elif [[ -f "$secrets_dir/authentik-api-token.txt" && ! -L "$secrets_dir/authentik-api-token.txt" ]]; then
        safe_atomic_write_console_file "$console_secrets_dir" "authentik-api-token.txt" 0440 0 10003 <"$secrets_dir/authentik-api-token.txt"
    fi

    local sec_name
    rm -f -- "$console_secrets_dir/oscar-tunnel-shared-secret.txt"
    for sec_name in \
        oidc-client-secret.txt \
        hub-console-internal-secret.txt; do
        if [[ -f "$secrets_dir/$sec_name" && ! -L "$secrets_dir/$sec_name" ]]; then
            safe_atomic_write_console_file "$console_secrets_dir" "$sec_name" 0440 0 10003 <"$secrets_dir/$sec_name"
        fi
    done

    # Mirror per-site tunnel shared secrets for Hub Admin SSO reference display
    rm -f -- "$console_secrets_dir/site-tunnel-secrets"/*.txt
    if [[ -d $site_tunnel_secrets_dir && ! -L $site_tunnel_secrets_dir ]]; then
        local st_file st_base
        for st_file in "$site_tunnel_secrets_dir"/*.txt; do
            [[ -f $st_file && ! -L $st_file ]] || continue
            st_base=$(basename -- "$st_file")
            safe_atomic_write_console_file "$console_secrets_dir/site-tunnel-secrets" "$st_base" 0440 0 10003 <"$st_file"
        done
    fi

    # Mirror per-academy shared secrets for Hub Admin reference display
    rm -f -- "$console_secrets_dir/academy-secrets"/*.txt
    if [[ -d $academy_secrets_dir && ! -L $academy_secrets_dir ]]; then
        local ac_file ac_base
        for ac_file in "$academy_secrets_dir"/*.txt; do
            [[ -f $ac_file && ! -L $ac_file ]] || continue
            ac_base=$(basename -- "$ac_file")
            safe_atomic_write_console_file "$console_secrets_dir/academy-secrets" "$ac_base" 0440 0 10003 <"$ac_file"
        done
    fi

    chmod 0750 "$console_dir" "$console_meta_dir" "$console_meta_dir/sites" "$console_data_dir" "$backups_dir"
    chmod 0770 "$console_jobs_dir" "$console_queue_dir"
    chmod 0700 "$console_secrets_dir" "$console_secrets_dir/site-tunnel-secrets" "$console_secrets_dir/academy-secrets"

    if [[ $(id -u) -eq 0 ]]; then
        chown -h 0:0 "$console_staging_dir"
        # Keep console_dir, console_data_dir, console_meta_dir, and console_secrets_dir owned by
        # root:10003 (read-only for UID 10003) so hub-console cannot plant symlinks in them.
        chown -h 0:10003 "$console_dir" "$console_data_dir" "$console_meta_dir" "$console_meta_dir/sites" \
            "$console_secrets_dir" "$console_secrets_dir/site-tunnel-secrets" \
            "$console_secrets_dir/academy-secrets" "$backups_dir"
        chmod 0550 "$console_secrets_dir" "$console_secrets_dir/site-tunnel-secrets" "$console_secrets_dir/academy-secrets"
        # Only jobs/ and queue/ are writable by UID 10003 (never recurse chown -R into them!).
        chown -h 10003:10003 "$console_jobs_dir" "$console_queue_dir"

        local bfile
        for bfile in "$backups_dir"/oscar-hub-backup-*.tar.gz.enc; do
            [[ -f $bfile && ! -L $bfile ]] || continue
            chown -h 0:10003 "$bfile"
            chmod 0640 "$bfile"
        done
        # Unencrypted backup archives stay strictly root-only (0600) so hub-console never reads raw Hub secrets.
        for bfile in "$backups_dir"/oscar-hub-backup-*.tar.gz; do
            [[ -f $bfile && ! -L $bfile ]] || continue
            chown -h 0:0 "$bfile"
            chmod 0600 "$bfile"
        done
    fi
}

# Atomically write stdin bytes into academy-router runtime directory via root-owned 0700 staging
# using O_NOFOLLOW + O_DIRECTORY + fchmod + fchown + renameat (immune to symlink races).
safe_atomic_write_router_file() {
    local target_dir=$1 filename=$2 mode_octal=$3 owner_uid=$4 owner_gid=$5
    mkdir -p "$academy_router_staging_dir" "$target_dir"
    chmod 0700 "$academy_router_staging_dir"
    if [[ $(id -u) -eq 0 ]]; then
        chown -h 0:0 "$academy_router_staging_dir"
    fi
    python3 -c '
import os, re, secrets, sys

state_dir, stage_dir, target_dir, filename, mode_str, uid_str, gid_str = sys.argv[1:8]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", filename) or ".." in filename:
    sys.exit(f"Unsafe target filename: {filename}")
mode = int(mode_str, 8)
uid = int(uid_str)
gid = int(gid_str)
data = sys.stdin.buffer.read()

def open_dir_nofollow(base: str, rel_parts: list[str]) -> int:
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in rel_parts:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

rel_stage = os.path.relpath(stage_dir, state_dir)
rel_target = os.path.relpath(target_dir, state_dir)
if rel_stage.startswith("..") or rel_target.startswith(".."):
    sys.exit("Target directory escapes state_dir")
stage_parts = [] if rel_stage == "." else [p for p in rel_stage.split(os.sep) if p and p != "."]
target_parts = [] if rel_target == "." else [p for p in rel_target.split(os.sep) if p and p != "."]

stage_fd = open_dir_nofollow(state_dir, stage_parts)
target_fd = -1
tmp_name = f".stage-{os.getpid()}-{secrets.token_hex(8)}.tmp"
fd = -1
try:
    st_stage = os.fstat(stage_fd)
    if os.geteuid() == 0 and (st_stage.st_uid != 0 or (st_stage.st_mode & 0o077)):
        sys.exit("Staging directory must be root-owned 0700")
    target_fd = open_dir_nofollow(state_dir, target_parts)
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
    finally:
        os.close(fd)
        fd = -1
    os.replace(tmp_name, filename, src_dir_fd=stage_fd, dst_dir_fd=target_fd)
except Exception:
    try:
        os.unlink(tmp_name, dir_fd=stage_fd)
    except OSError:
        pass
    raise
finally:
    if target_fd >= 0:
        os.close(target_fd)
    os.close(stage_fd)
' "$state_dir" "$academy_router_staging_dir" "$target_dir" "$filename" "$mode_octal" "$owner_uid" "$owner_gid"
}

sync_academy_router_runtime_files() {
    local node_count
    node_count=$(get_academy_node_count)
    if (( node_count < 2 )); then
        if [[ -d $academy_router_dir && ! -L $academy_router_dir ]]; then
            chmod 0750 "$academy_router_dir" 2>/dev/null || true
            chmod 0750 "$academy_router_dir/secrets" 2>/dev/null || true
            rm -rf -- "$academy_router_dir"
        fi
        if [[ -d $academy_router_staging_dir && ! -L $academy_router_staging_dir ]]; then
            rm -rf -- "$academy_router_staging_dir"
        fi
        if [[ -d $caddy_site_secrets_dir && ! -L $caddy_site_secrets_dir ]]; then
            rm -f -- "$caddy_site_secrets_dir"/*-router.caddy
        fi
        return 0
    fi

    local check_dir
    for check_dir in "$academy_router_dir" "$academy_router_dir/secrets" "$academy_router_staging_dir"; do
        [[ ! -L $check_dir ]] || fail "Refusing to operate on symlink directory: $check_dir"
    done

    mkdir -p "$secrets_dir" "$academy_secrets_dir" "$academy_router_dir/secrets" "$academy_router_staging_dir"
    chmod 0700 "$secrets_dir" "$academy_secrets_dir" "$academy_router_staging_dir"
    chmod 0750 "$academy_router_dir" "$academy_router_dir/secrets"

    ensure_secret_file "$secrets_dir/academy-router-internal-secret.txt" 32 >/dev/null
    ensure_secret_file "$secrets_dir/academy-router-cookie-key.txt" 32 >/dev/null

    safe_atomic_write_router_file "$academy_router_dir" "internal-secret.txt" 0440 0 10004 <"$secrets_dir/academy-router-internal-secret.txt"
    safe_atomic_write_router_file "$academy_router_dir" "cookie-key.txt" 0440 0 10004 <"$secrets_dir/academy-router-cookie-key.txt"

    rm -f -- "$academy_router_dir/secrets"/*.txt
    local n_id n_sec_name n_sec_path
    while IFS=$'\t' read -r n_id n_sec_name; do
        [[ -n $n_id && -n $n_sec_name ]] || continue
        n_sec_path="$academy_secrets_dir/$n_sec_name"
        ensure_secret_file "$n_sec_path" 32 >/dev/null
        safe_atomic_write_router_file "$academy_router_dir/secrets" "$n_id.txt" 0440 0 10004 <"$n_sec_path"
    done < <(python3 - "$academy_file" <<'PY'
import json, re, sys
node_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
sec_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.txt\Z")
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    meta = json.load(fh)
slug = str(meta.get("slug") or "academy").strip().lower()
raw_nodes = meta.get("nodes") if isinstance(meta.get("nodes"), list) and meta.get("nodes") else [{
    "id": str(meta.get("nodeName") or slug).strip().lower() if str(meta.get("mode") or "tunnel").lower() == "tunnel" else slug,
    "secretFile": f"{slug}.txt",
}]
for idx, n in enumerate(raw_nodes):
    if not isinstance(n, dict):
        continue
    nid = str(n.get("id") or n.get("nodeName") or f"node-{idx+1}").strip().lower()
    sec_name = str(n.get("secretFile") or (f"{slug}.txt" if idx == 0 else f"node-{nid}.txt")).strip()
    if node_re.match(nid) and sec_re.match(sec_name) and ".." not in sec_name:
        print(f"{nid}\t{sec_name}")
PY
)

    python3 - "$academy_file" <<'PY' \
        | safe_atomic_write_router_file "$academy_router_dir" "pool.json" 0440 0 10004
import json, re, sys
node_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    meta = json.load(fh)
slug = str(meta.get("slug") or "academy").strip().lower()
raw_nodes = meta.get("nodes") if isinstance(meta.get("nodes"), list) and meta.get("nodes") else [{
    "id": str(meta.get("nodeName") or slug).strip().lower() if str(meta.get("mode") or "tunnel").lower() == "tunnel" else slug,
    "displayName": str(meta.get("displayName") or "OSCAR Academy").strip(),
    "mode": str(meta.get("mode") or "tunnel").strip().lower(),
    "nodeName": str(meta.get("nodeName") or "oscar-academy").strip().lower(),
    "localUpstream": str(meta.get("localUpstream") or "").strip(),
}]
out_nodes = []
for idx, n in enumerate(raw_nodes):
    if not isinstance(n, dict):
        continue
    mode = str(n.get("mode") or "tunnel").strip().lower()
    if mode not in ("tunnel", "local-upstream"):
        mode = "tunnel"
    nid = str(n.get("id") or n.get("nodeName") or f"node-{idx+1}").strip().lower()
    if not node_re.match(nid):
        continue
    out_nodes.append({
        "id": nid,
        "displayName": str(n.get("displayName") or nid).strip(),
        "mode": mode,
        "nodeName": str(n.get("nodeName") or nid).strip().lower() if mode == "tunnel" else "",
        "localUpstream": str(n.get("localUpstream") or "").strip() if mode == "local-upstream" else "",
        "secretFile": f"/run/academy-router/secrets/{nid}.txt",
    })
print(json.dumps({"version": 2, "slug": slug, "nodes": out_nodes}, indent=2))
PY

    if [[ $(id -u) -eq 0 ]]; then
        chown -h 0:0 "$academy_router_staging_dir"
        chown -h 0:10004 "$academy_router_dir" "$academy_router_dir/secrets"
        chmod 0550 "$academy_router_dir" "$academy_router_dir/secrets"
    else
        chmod 0750 "$academy_router_dir" "$academy_router_dir/secrets"
    fi
}

write_compose_env() {
    local hub_domain pg_pass ak_secret ak_bootstrap ak_token console_secret admin_email bind_addr stun_bind compose_profiles="" academy_nodes
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    pg_pass=$(tr -d '\r\n' <"$secrets_dir/authentik-postgres-password.txt")
    ak_secret=$(tr -d '\r\n' <"$secrets_dir/authentik-secret-key.txt")
    ak_bootstrap=$(tr -d '\r\n' <"$secrets_dir/authentik-bootstrap-password.txt")
    ak_token=$(tr -d '\r\n' <"$secrets_dir/authentik-api-token.txt")
    console_secret=$(ensure_secret_file "$secrets_dir/hub-console-internal-secret.txt" 24)
    admin_email=$(read_kv "$config_file" ADMIN_EMAIL)
    bind_addr=$(read_kv "$config_file" CADDY_BIND_ADDRESS)
    stun_bind=$(read_kv "$config_file" HEADSCALE_STUN_BIND)
    academy_nodes=$(get_academy_node_count)
    if (( academy_nodes >= 2 )); then
        compose_profiles="academy-pool"
    fi

    cat >"$compose_env_file" <<EOF
HUB_STATE_DIR=$state_dir
HUB_DOMAIN=$hub_domain
COMPOSE_PROFILES=$compose_profiles
HEADSCALE_VERSION=$HEADSCALE_VERSION
HEADSCALE_DIGEST=$HEADSCALE_DIGEST
TAILSCALE_VERSION=$TAILSCALE_VERSION
TAILSCALE_DIGEST=$TAILSCALE_DIGEST
CADDY_VERSION=$CADDY_VERSION
CADDY_DIGEST=$CADDY_DIGEST
AUTHENTIK_VERSION=$AUTHENTIK_VERSION
AUTHENTIK_DIGEST=$AUTHENTIK_DIGEST
POSTGRES_VERSION=$POSTGRES_VERSION
POSTGRES_DIGEST=$POSTGRES_DIGEST
PYTHON_VERSION=$PYTHON_VERSION
PYTHON_DIGEST=$PYTHON_DIGEST
GOLANG_VERSION=$GOLANG_VERSION
GOLANG_DIGEST=$GOLANG_DIGEST
HUB_HEADSCALE_URL=https://vpn.$hub_domain
CADDY_BIND_ADDRESS=${bind_addr:-0.0.0.0}
HEADSCALE_STUN_BIND=${stun_bind:-0.0.0.0}
HUB_CONSOLE_INTERNAL_SECRET=$console_secret
AUTHENTIK_POSTGRES_USER=authentik
AUTHENTIK_POSTGRES_DB=authentik
AUTHENTIK_POSTGRES_PASSWORD=$pg_pass
AUTHENTIK_SECRET_KEY=$ak_secret
AUTHENTIK_BOOTSTRAP_PASSWORD=$ak_bootstrap
AUTHENTIK_BOOTSTRAP_EMAIL=$admin_email
AUTHENTIK_BOOTSTRAP_TOKEN=$ak_token
AUTHENTIK_WEB__BASE_URL=https://auth.$hub_domain
EOF
    chmod 0600 "$compose_env_file"
}

render_authentik_blueprint() {
    local hub_domain oidc_client_id forward_auth_validity webauthn_uv active_academy_slug
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    oidc_client_id=$(read_kv "$config_file" OIDC_CLIENT_ID)
    [[ -n $oidc_client_id ]] || oidc_client_id="oscar-federation-hub"
    forward_auth_validity=$(read_kv "$config_file" HUB_FORWARD_AUTH_VALIDITY)
    [[ -n $forward_auth_validity ]] || forward_auth_validity="hours=8"
    webauthn_uv=$(read_kv "$config_file" HUB_WEBAUTHN_USER_VERIFICATION)
    case $webauthn_uv in
        required|preferred|discouraged) ;;
        *) webauthn_uv="required" ;;
    esac
    active_academy_slug=$(get_configured_academy_slug)

    # Read OIDC client secret directly from file in Python so it never appears in argv
    python3 - \
        "$repo_root/blueprints/oscar-federation.yaml.tmpl" \
        "$rendered_dir/oscar-federation.yaml" \
        "$secrets_dir/oidc-client-secret.txt" \
        "$hub_domain" \
        "$oidc_client_id" \
        "$forward_auth_validity" \
        "$webauthn_uv" \
        "$active_academy_slug" <<'PY'
import os, re, sys

tmpl_path, out_path, secret_file, domain, client_id, fa_validity, webauthn_uv, academy_slug = sys.argv[1:9]
with open(secret_file, "r", encoding="utf-8") as sf:
    oidc_secret = sf.read().strip()
with open(tmpl_path, "r", encoding="utf-8") as tf:
    text = tf.read()
escaped_domain = re.escape(domain)
if academy_slug and academy_slug != "academy" and re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?", academy_slug):
    text = text.replace("|hub-gateway|academy)", f"|hub-gateway|academy|{re.escape(academy_slug)})")
text = (
    text.replace("__HUB_DOMAIN__", domain)
    .replace("__HUB_DOMAIN_ESCAPED__", escaped_domain)
    .replace("__OIDC_CLIENT_ID__", client_id)
    .replace("__OIDC_CLIENT_SECRET__", oidc_secret)
    .replace("__FORWARD_AUTH_VALIDITY__", fa_validity)
    .replace("__WEBAUTHN_UV__", webauthn_uv)
)
tmp_path = f"{out_path}.tmp.{os.getpid()}"
with open(tmp_path, "w", encoding="utf-8") as of:
    of.write(text)
os.chmod(tmp_path, 0o644)
os.replace(tmp_path, out_path)
PY
}

render_site_caddyfile() {
    local site_slug=$1 display_name=$2 with_trusted_headers=${3:-true}
    local maint_mode=${4:-} maint_reason=${5:-} maint_allow=${6:-} mobile_ingest=${7:-}
    local hub_domain secret_header_line="" per_site_secret_file="$site_tunnel_secrets_dir/$site_slug.txt"
    local site_env="$sites_dir/$site_slug.env"
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    mkdir -p "$caddy_sites_dir" "$caddy_site_secrets_dir" "$site_tunnel_secrets_dir"
    chmod 0700 "$caddy_site_secrets_dir" "$site_tunnel_secrets_dir"

    if [[ -z $maint_mode && -f $site_env && ! -L $site_env ]]; then
        maint_mode=$(read_kv "$site_env" MAINTENANCE_MODE)
        maint_reason=$(read_kv "$site_env" MAINTENANCE_REASON)
        maint_allow=$(read_kv "$site_env" MAINTENANCE_ALLOW_USERS)
    fi
    if [[ -z $mobile_ingest && -f $site_env && ! -L $site_env ]]; then
        mobile_ingest=$(read_kv "$site_env" MOBILE_INGEST_ENABLED)
    fi
    [[ $maint_mode == true ]] || maint_mode="false"
    [[ $mobile_ingest == true ]] || mobile_ingest="false"
    [[ -n $maint_reason ]] || maint_reason="Down for scheduled maintenance / automated testing"

    if [[ $with_trusted_headers == true ]]; then
        # Mandatory dedicated per-site tunnel shared secret (H-16; zero global fallback).
        # Auto-mints a unique secret on first render for any pre-existing site being upgraded.
        ensure_secret_file "$per_site_secret_file" 24 >/dev/null
        # Write per-site secret snippet inside 0700 root-only caddy/site-secrets/
        # without exposing raw secret in argv or 0644 caddy/sites/<slug>.caddy.
        python3 - "$per_site_secret_file" "$caddy_site_secrets_dir/$site_slug.caddy" <<'PY'
import os, sys
sec_file, out_file = sys.argv[1:3]
with open(sec_file, "r", encoding="utf-8") as fh:
    secret = fh.read().strip()
if not secret or '"' in secret or "\n" in secret or "\r" in secret:
    sys.exit("Invalid per-site tunnel shared secret")
tmp = f"{out_file}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(f'header_up X-Oscar-Tunnel-Secret "{secret}"\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, out_file)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
        secret_header_line="					import /etc/caddy/site-secrets/$site_slug.caddy"
    else
        rm -f -- "$caddy_site_secrets_dir/$site_slug.caddy"
    fi

    local active_academy_slug
    active_academy_slug=$(get_configured_academy_slug)

    python3 - \
        "$repo_root/templates/caddy-site.caddy.tmpl" \
        "$caddy_sites_dir/$site_slug.caddy" \
        "$site_slug" \
        "$display_name" \
        "$hub_domain" \
        "$secret_header_line" \
        "$maint_mode" \
        "$maint_reason" \
        "$maint_allow" \
        "$active_academy_slug" \
        "$mobile_ingest" <<'PY'
import html
import json
import os
import re
import sys

(
    tmpl_path,
    out_path,
    slug,
    display_name,
    domain,
    secret_line,
    maint_mode,
    maint_reason,
    maint_allow,
    academy_slug,
    mobile_ingest,
) = sys.argv[1:12]

with open(tmpl_path, "r", encoding="utf-8") as fh:
    raw_tmpl = fh.read()
if academy_slug and academy_slug != "academy" and re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?", academy_slug):
    raw_tmpl = raw_tmpl.replace("|hub-gateway|academy|", f"|hub-gateway|academy|{re.escape(academy_slug)}|")
lines = raw_tmpl.splitlines()
escaped_domain = re.escape(domain)

maint_matchers = ""
maint_fed_guard = ""
maint_guard = ""
maint_sb_matchers = ""
maint_sb_guard = ""

if maint_mode == "true":
    allow_users = [
        u.strip()
        for u in maint_allow.split(",")
        if u.strip() and re.fullmatch(r"[A-Za-z0-9._-]+", u.strip())
    ]
    user_not_line = ""
    if allow_users:
        escaped_users = "|".join(re.escape(u) for u in allow_users)
        user_not_line = f'\n\t\tnot header_regexp maint_user X-Authentik-Username "^(?i)({escaped_users})$"'

    maint_matchers = (
        "\t@maintenance_api_blocked {\n"
        "\t\tpath /sensorhub/* /api/*\n"
        '\t\tnot header_regexp maint_group X-Authentik-Groups "(^|\\|)\\s*authentik Admins\\s*(\\||$)"'
        f"{user_not_line}\n"
        "\t}\n"
        "\t@maintenance_page_blocked {\n"
        "\t\tnot path /sensorhub/* /api/*\n"
        '\t\tnot header_regexp maint_group X-Authentik-Groups "(^|\\|)\\s*authentik Admins\\s*(\\||$)"'
        f"{user_not_line}\n"
        "\t}"
    )

    api_json = json.dumps(
        {
            "status": "maintenance",
            "site": slug,
            "displayName": display_name,
            "message": maint_reason,
        },
        ensure_ascii=True,
    )
    # Escape backticks/braces so Caddyfile placeholder evaluation never interprets user text
    api_json_safe = api_json.replace("`", "'").replace("{", "\\{").replace("}", "\\}")
    esc_display = html.escape(display_name, quote=True).replace("{", "&#123;").replace("}", "&#125;")
    esc_reason = html.escape(maint_reason, quote=True).replace("{", "&#123;").replace("}", "&#125;")
    esc_host = html.escape(f"{slug}.{domain}", quote=True)
    esc_hub = html.escape(domain, quote=True)

    maint_html = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "  <meta http-equiv=\"refresh\" content=\"30\">\n"
        f"  <title>{esc_display} — Down for Testing / Maintenance</title>\n"
        "  <style>\n"
        "    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1220;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:24px}\n"
        "    .card{max-width:560px;width:100%;background:#111c32;border:1px solid #f59e0b66;border-radius:14px;padding:28px 32px;box-shadow:0 20px 50px rgba(0,0,0,.45)}\n"
        "    .pill{display:inline-block;background:#f59e0b22;color:#fbbf24;border:1px solid #f59e0b66;border-radius:999px;padding:4px 12px;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}\n"
        "    h1{margin:14px 0 8px;font-size:24px;color:#f8fafc}\n"
        "    .host{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;color:#94a3b8;margin-bottom:18px}\n"
        "    .reason{background:#0b1220;border-left:3px solid #f59e0b;border-radius:6px;padding:12px 14px;color:#fde68a;font-size:15px;line-height:1.5;margin-bottom:18px}\n"
        "    p{margin:0 0 12px;color:#cbd5e1;font-size:14px;line-height:1.6}\n"
        "    .actions{margin-top:20px;display:flex;gap:12px;flex-wrap:wrap}\n"
        "    a{display:inline-block;padding:9px 16px;border-radius:8px;text-decoration:none;font-size:14px;font-weight:600;background:#1e293b;color:#f8fafc;border:1px solid #334155}\n"
        "    a:hover{background:#334155}\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <main class=\"card\" role=\"status\" aria-live=\"polite\">\n"
        "    <span class=\"pill\">Down &middot; Testing / Maintenance</span>\n"
        f"    <h1>{esc_display} is Temporarily Unavailable</h1>\n"
        f"    <div class=\"host\">{esc_host}</div>\n"
        f"    <div class=\"reason\">{esc_reason}</div>\n"
        "    <p>This OSCAR portal is currently restricted to Hub Administrators while maintenance or automated regression testing is running.</p>\n"
        "    <p>This page checks automatically every 30 seconds and will return to normal as soon as testing completes.</p>\n"
        "    <div class=\"actions\">\n"
        f"      <a href=\"https://{esc_hub}/\">Return to OSCAR Hub Portal</a>\n"
        "    </div>\n"
        "  </main>\n"
        "</body>\n"
        "</html>"
    )

    maint_fed_guard = (
        '\t\t\theader Content-Type "application/json; charset=utf-8"\n'
        '\t\t\theader Retry-After "300"\n'
        '\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        f"\t\t\trespond `{api_json_safe}` 503"
    )

    maint_guard = (
        "\t\t\t\thandle @maintenance_api_blocked {\n"
        '\t\t\t\t\theader Content-Type "application/json; charset=utf-8"\n'
        '\t\t\t\t\theader Retry-After "300"\n'
        '\t\t\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        f"\t\t\t\t\trespond `{api_json_safe}` 503\n"
        "\t\t\t\t}\n"
        "\t\t\t\thandle @maintenance_page_blocked {\n"
        '\t\t\t\t\theader Content-Type "text/html; charset=utf-8"\n'
        '\t\t\t\t\theader Retry-After "300"\n'
        '\t\t\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        "\t\t\t\t\trespond <<OSCAR_MAINT_HTML\n"
        f"{maint_html}\n"
        "OSCAR_MAINT_HTML 503\n"
        "\t\t\t\t}\n"
        '\t\t\t\theader X-Oscar-Maintenance-Bypass "1"'
    )

    maint_sb_matchers = (
        "\t@maintenance_sb_blocked {\n"
        '\t\tnot header_regexp maint_sb_group X-Authentik-Groups "(^|\\|)\\s*authentik Admins\\s*(\\||$)"'
        f"{user_not_line.replace('maint_user', 'maint_sb_user')}\n"
        "\t}"
    )
    maint_sb_guard = (
        "\t\thandle @maintenance_sb_blocked {\n"
        '\t\t\theader Content-Type "text/html; charset=utf-8"\n'
        '\t\t\theader Retry-After "300"\n'
        '\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        "\t\t\trespond <<OSCAR_MAINT_HTML\n"
        f"{maint_html}\n"
        "OSCAR_MAINT_HTML 503\n"
        "\t\t}\n"
        '\t\theader X-Oscar-Maintenance-Bypass "1"'
    )

mobile_ingest_matcher = ""
mobile_ingest_handler = ""
if mobile_ingest == "true":
    mobile_ingest_matcher = (
        "\t@mobile_ingest {\n"
        "\t\tmethod GET POST\n"
        "\t\tpath_regexp mobile_path ^/sensorhub/buckets/mobile/[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/(live|event(/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?))?$\n"
        "\t}"
    )
    maint_mobile_line = f"{maint_fed_guard}\n" if maint_fed_guard else ""
    mobile_ingest_handler = (
        "\t\t# Opt-in OSCAR-MIKE phone detector ingest (/sensorhub/buckets/mobile/<lane>).\n"
        "\t\t# Caps upload body at 18MB at the Hub edge and strips Trusted Tunnel SSO headers\n"
        "\t\t# and browser cookies so only lane-bound Bearer oscar_mob_* tokens (or explicit\n"
        "\t\t# Basic allowedUsers) authorize requests. All other paths stay locked behind\n"
        "\t\t# Authentik Zero-Trust Forward-Auth.\n"
        "\t\thandle @mobile_ingest {\n"
        f"{maint_mobile_line}"
        "\t\t\trequest_body {\n"
        "\t\t\t\tmax_size 18MB\n"
        "\t\t\t}\n"
        f"\t\t\treverse_proxy https://oscar-{slug}.oscar.internal:443 {{\n"
        "\t\t\t\tflush_interval -1\n"
        "\t\t\t\theader_up Host {http.request.host}\n"
        "\t\t\t\theader_up X-Forwarded-Proto https\n"
        "\t\t\t\theader_up -Cookie\n"
        "\t\t\t\theader_up -X-Authentik-*\n"
        "\t\t\t\theader_up -X-Oscar-Tunnel-Secret\n"
        "\t\t\t\theader_up -X-Hub-Internal-Secret\n"
        "\t\t\t\theader_down -Set-Cookie\n"
        "\t\t\t\theader_down -Access-Control-Allow-Origin\n"
        "\t\t\t\theader_down -Access-Control-Allow-Credentials\n"
        "\t\t\t\ttransport http {\n"
        "\t\t\t\t\tnetwork_proxy url socks5://hub-tailscale:1055\n"
        "\t\t\t\t\ttls_insecure_skip_verify\n"
        "\t\t\t\t\tdial_timeout 10s\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t}"
    )

out_lines = []
for line in lines:
    if line == "__TRUSTED_SECRET_HEADER_LINE__":
        if secret_line:
            out_lines.append(secret_line)
        continue
    if line == "__MOBILE_INGEST_MATCHER_BLOCK__":
        if mobile_ingest_matcher:
            out_lines.append(mobile_ingest_matcher)
        continue
    if line == "__MOBILE_INGEST_HANDLER_BLOCK__":
        if mobile_ingest_handler:
            out_lines.append(mobile_ingest_handler)
        continue
    if line == "__MAINTENANCE_MATCHERS_BLOCK__":
        if maint_matchers:
            out_lines.append(maint_matchers)
        continue
    if line == "__MAINTENANCE_FEDERATION_GUARD__":
        if maint_fed_guard:
            out_lines.append(maint_fed_guard)
        continue
    if line == "__MAINTENANCE_GUARD_BLOCK__":
        if maint_guard:
            out_lines.append(maint_guard)
        continue
    if line == "__MAINTENANCE_SANDBOX_MATCHERS_BLOCK__":
        if maint_sb_matchers:
            out_lines.append(maint_sb_matchers)
        continue
    if line == "__MAINTENANCE_SANDBOX_GUARD_BLOCK__":
        if maint_sb_guard:
            out_lines.append(maint_sb_guard)
        continue
    out_lines.append(
        line.replace("__SITE_SLUG__", slug)
        .replace("__SITE_DISPLAY_NAME__", display_name)
        .replace("__HUB_DOMAIN__", domain)
        .replace("__HUB_DOMAIN_ESCAPED__", escaped_domain)
    )
tmp = f"{out_path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as of:
    of.write("\n".join(out_lines) + "\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)
PY
}

render_academy_caddyfile() {
    [[ -f $academy_file && ! -L $academy_file ]] || return 0
    local hub_domain
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    mkdir -p "$caddy_sites_dir" "$caddy_site_secrets_dir" "$academy_secrets_dir"
    chmod 0700 "$caddy_site_secrets_dir" "$academy_secrets_dir"

    local ac_slug node_count
    ac_slug=$(get_configured_academy_slug)
    if [[ -z $ac_slug ]] || ! valid_academy_slug "$ac_slug"; then
        return 0
    fi
    node_count=$(get_academy_node_count)

    local secret_header_line=""
    if (( node_count >= 2 )); then
        local router_secret_file="$secrets_dir/academy-router-internal-secret.txt"
        ensure_secret_file "$router_secret_file" 32 >/dev/null
        rm -f -- "$caddy_site_secrets_dir/$ac_slug.caddy"
        python3 - "$router_secret_file" "$caddy_site_secrets_dir/$ac_slug-router.caddy" <<'PY'
import os, sys
sec_file, out_file = sys.argv[1:3]
with open(sec_file, "r", encoding="utf-8") as fh:
    secret = fh.read().strip()
if not secret or '"' in secret or "\n" in secret or "\r" in secret:
    sys.exit("Invalid academy-router internal secret")
tmp = f"{out_file}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(f'header_up X-Hub-Academy-Router-Secret "{secret}"\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, out_file)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
        secret_header_line="			import /etc/caddy/site-secrets/$ac_slug-router.caddy"
    else
        rm -f -- "$caddy_site_secrets_dir/$ac_slug-router.caddy"
        local node0_sec_name
        node0_sec_name=$(python3 - "$academy_file" "$ac_slug" <<'PY'
import json, re, sys
sec_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.txt\Z")
meta_path, slug = sys.argv[1:3]
sec_name = f"{slug}.txt"
try:
    with open(meta_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    nodes = meta.get("nodes")
    if isinstance(nodes, list) and nodes and isinstance(nodes[0], dict):
        cand = str(nodes[0].get("secretFile") or "").strip()
        if sec_re.match(cand) and ".." not in cand:
            sec_name = cand
except Exception:
    pass
print(sec_name)
PY
)
        local ac_secret_file="$academy_secrets_dir/$node0_sec_name"
        ensure_secret_file "$ac_secret_file" 32 >/dev/null

        # Write per-academy secret snippet inside 0700 root-only caddy/site-secrets/
        # without exposing raw secret in argv or 0644 caddy/sites/<slug>.caddy.
        python3 - "$ac_secret_file" "$caddy_site_secrets_dir/$ac_slug.caddy" <<'PY'
import os, sys
sec_file, out_file = sys.argv[1:3]
with open(sec_file, "r", encoding="utf-8") as fh:
    secret = fh.read().strip()
if not secret or '"' in secret or "\n" in secret or "\r" in secret:
    sys.exit("Invalid per-academy shared secret")
tmp = f"{out_file}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(f'header_up X-Oscar-Academy-Secret "{secret}"\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, out_file)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
        secret_header_line="			import /etc/caddy/site-secrets/$ac_slug.caddy"
    fi

    python3 - \
        "$repo_root/templates/caddy-academy.caddy.tmpl" \
        "$academy_file" \
        "$caddy_sites_dir/$ac_slug.caddy" \
        "$hub_domain" \
        "$secret_header_line" <<'PY'
import html
import json
import os
import re
import sys

tmpl_path, meta_path, out_path, domain, secret_line = sys.argv[1:6]
with open(meta_path, "r", encoding="utf-8") as mf:
    meta = json.load(mf)
if not isinstance(meta, dict) or not meta.get("enabled"):
    sys.exit(0)

slug = str(meta.get("slug") or "academy").strip().lower()
display_name = str(meta.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy"
raw_nodes = meta.get("nodes") if isinstance(meta.get("nodes"), list) and len(meta.get("nodes")) > 0 else [{
    "mode": str(meta.get("mode") or "tunnel").strip().lower(),
    "nodeName": str(meta.get("nodeName") or "oscar-academy").strip().lower(),
    "localUpstream": str(meta.get("localUpstream") or "").strip(),
}]
nodes = [n for n in raw_nodes if isinstance(n, dict)]
if not nodes:
    sys.exit(0)

maint_mode = bool(meta.get("maintenanceMode", False))
maint_reason = str(meta.get("maintenanceReason") or "").strip() or "Down for scheduled maintenance / automated testing"
raw_allow = meta.get("maintenanceAllowUsers") or []
if isinstance(raw_allow, str):
    raw_allow = [u.strip() for u in raw_allow.split(",") if u.strip()]
allow_users = [
    str(u).strip()
    for u in raw_allow
    if str(u).strip() and re.fullmatch(r"[A-Za-z0-9._-]+", str(u).strip())
]

if len(nodes) >= 2:
    mode_label = f"academy-pool ({len(nodes)} nodes via academy-router)"
    upstream_url = "http://academy-router:8095"
    transport_block = (
        "\t\t\ttransport http {\n"
        "\t\t\t\tdial_timeout 10s\n"
        "\t\t\t}"
    )
else:
    n0 = nodes[0]
    mode = str(n0.get("mode") or meta.get("mode") or "tunnel").strip().lower()
    node_name = str(n0.get("nodeName") or meta.get("nodeName") or "oscar-academy").strip().lower()
    local_upstream = str(n0.get("localUpstream") or meta.get("localUpstream") or "").strip()
    if mode == "local-upstream" and local_upstream:
        mode_label = "local-upstream"
        upstream_url = f"http://{local_upstream}"
        transport_block = (
            "\t\t\ttransport http {\n"
            "\t\t\t\tdial_timeout 10s\n"
            "\t\t\t}"
        )
    else:
        mode_label = "tunnel"
        upstream_url = f"http://{node_name}.oscar.internal:18445"
        transport_block = (
            "\t\t\ttransport http {\n"
            "\t\t\t\tnetwork_proxy url socks5://hub-tailscale:1055\n"
            "\t\t\t\tdial_timeout 10s\n"
            "\t\t\t}"
        )

maint_matchers = ""
maint_guard = ""
if maint_mode:
    user_not_line = ""
    if allow_users:
        escaped_users = "|".join(re.escape(u) for u in allow_users)
        user_not_line = f'\n\t\tnot header_regexp maint_user X-Authentik-Username "^(?i)({escaped_users})$"'

    maint_matchers = (
        "\t@maintenance_api_blocked {\n"
        "\t\tpath /sensorhub/* /api/*\n"
        '\t\tnot header_regexp maint_group X-Authentik-Groups "(^|\\|)\\s*authentik Admins\\s*(\\||$)"'
        f"{user_not_line}\n"
        "\t}\n"
        "\t@maintenance_page_blocked {\n"
        "\t\tnot path /sensorhub/* /api/*\n"
        '\t\tnot header_regexp maint_group X-Authentik-Groups "(^|\\|)\\s*authentik Admins\\s*(\\||$)"'
        f"{user_not_line}\n"
        "\t}"
    )

    api_json = json.dumps(
        {
            "status": "maintenance",
            "site": slug,
            "displayName": display_name,
            "message": maint_reason,
        },
        ensure_ascii=True,
    )
    api_json_safe = api_json.replace("`", "'").replace("{", "\\{").replace("}", "\\}")
    esc_display = html.escape(display_name, quote=True).replace("{", "&#123;").replace("}", "&#125;")
    esc_reason = html.escape(maint_reason, quote=True).replace("{", "&#123;").replace("}", "&#125;")
    esc_host = html.escape(f"{slug}.{domain}", quote=True)
    esc_hub = html.escape(domain, quote=True)

    maint_html = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "  <meta http-equiv=\"refresh\" content=\"30\">\n"
        f"  <title>{esc_display} — Down for Testing / Maintenance</title>\n"
        "  <style>\n"
        "    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1220;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:24px}\n"
        "    .card{max-width:560px;width:100%;background:#111c32;border:1px solid #f59e0b66;border-radius:14px;padding:28px 32px;box-shadow:0 20px 50px rgba(0,0,0,.45)}\n"
        "    .pill{display:inline-block;background:#f59e0b22;color:#fbbf24;border:1px solid #f59e0b66;border-radius:999px;padding:4px 12px;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}\n"
        "    h1{margin:14px 0 8px;font-size:24px;color:#f8fafc}\n"
        "    .host{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;color:#94a3b8;margin-bottom:18px}\n"
        "    .reason{background:#0b1220;border-left:3px solid #f59e0b;border-radius:6px;padding:12px 14px;color:#fde68a;font-size:15px;line-height:1.5;margin-bottom:18px}\n"
        "    p{margin:0 0 12px;color:#cbd5e1;font-size:14px;line-height:1.6}\n"
        "    .actions{margin-top:20px;display:flex;gap:12px;flex-wrap:wrap}\n"
        "    a{display:inline-block;padding:9px 16px;border-radius:8px;text-decoration:none;font-size:14px;font-weight:600;background:#1e293b;color:#f8fafc;border:1px solid #334155}\n"
        "    a:hover{background:#334155}\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <main class=\"card\" role=\"status\" aria-live=\"polite\">\n"
        "    <span class=\"pill\">Down &middot; Testing / Maintenance</span>\n"
        f"    <h1>{esc_display} is Temporarily Unavailable</h1>\n"
        f"    <div class=\"host\">{esc_host}</div>\n"
        f"    <div class=\"reason\">{esc_reason}</div>\n"
        "    <p>OSCAR Academy is currently restricted to Hub Administrators while maintenance or automated testing is running.</p>\n"
        "    <p>This page checks automatically every 30 seconds and will return to normal as soon as maintenance completes.</p>\n"
        "    <div class=\"actions\">\n"
        f"      <a href=\"https://{esc_hub}/\">Return to OSCAR Hub Portal</a>\n"
        "    </div>\n"
        "  </main>\n"
        "</body>\n"
        "</html>"
    )

    maint_guard = (
        "\t\thandle @maintenance_api_blocked {\n"
        '\t\t\theader Content-Type "application/json; charset=utf-8"\n'
        '\t\t\theader Retry-After "300"\n'
        '\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        f"\t\t\trespond `{api_json_safe}` 503\n"
        "\t\t}\n"
        "\t\thandle @maintenance_page_blocked {\n"
        '\t\t\theader Content-Type "text/html; charset=utf-8"\n'
        '\t\t\theader Retry-After "300"\n'
        '\t\t\theader Cache-Control "no-store, no-cache, must-revalidate"\n'
        "\t\t\trespond <<OSCAR_MAINT_HTML\n"
        f"{maint_html}\n"
        "OSCAR_MAINT_HTML 503\n"
        "\t\t}\n"
        '\t\theader X-Oscar-Maintenance-Bypass "1"'
    )

with open(tmpl_path, "r", encoding="utf-8") as tf:
    lines = tf.read().splitlines()

out_lines = []
for line in lines:
    if line == "__ACADEMY_SECRET_HEADER_LINE__":
        if secret_line:
            out_lines.append(secret_line)
        continue
    if line == "__ACADEMY_TRANSPORT_BLOCK__":
        out_lines.append(transport_block)
        continue
    if line == "__MAINTENANCE_MATCHERS_BLOCK__":
        if maint_matchers:
            out_lines.append(maint_matchers)
        continue
    if line == "__MAINTENANCE_GUARD_BLOCK__":
        if maint_guard:
            out_lines.append(maint_guard)
        continue
    out_lines.append(
        line.replace("__ACADEMY_SLUG__", slug)
        .replace("__ACADEMY_DISPLAY_NAME__", display_name)
        .replace("__ACADEMY_UPSTREAM_MODE__", mode_label)
        .replace("__ACADEMY_UPSTREAM_URL__", upstream_url)
        .replace("__HUB_DOMAIN__", domain)
    )

tmp = f"{out_path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as of:
    of.write("\n".join(out_lines) + "\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)
PY
}

render_all_site_caddyfiles() {
    local hub_domain admin_email esc_domain esc_email site_file slug display trusted m_mode m_reason m_allow
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    admin_email=$(read_kv "$config_file" ADMIN_EMAIL)
    esc_domain=$(escape_sed_replacement "$hub_domain")
    esc_email=$(escape_sed_replacement "$admin_email")
    mkdir -p "$caddy_dir" "$caddy_sites_dir" "$caddy_site_secrets_dir"
    chmod 0700 "$caddy_site_secrets_dir"
    sed \
        -e "s/__HUB_DOMAIN__/$esc_domain/g" \
        -e "s/__ADMIN_EMAIL__/$esc_email/g" \
        "$repo_root/templates/Caddyfile.tmpl" >"$caddy_dir/Caddyfile"
    chmod 0644 "$caddy_dir/Caddyfile"
    for site_file in "$sites_dir"/*.env; do
        [[ -f $site_file && ! -L $site_file ]] || continue
        slug=$(read_kv "$site_file" SITE_SLUG)
        display=$(read_kv "$site_file" SITE_DISPLAY_NAME)
        trusted=$(read_kv "$site_file" WITH_TRUSTED_HEADERS)
        m_mode=$(read_kv "$site_file" MAINTENANCE_MODE)
        m_reason=$(read_kv "$site_file" MAINTENANCE_REASON)
        m_allow=$(read_kv "$site_file" MAINTENANCE_ALLOW_USERS)
        m_mobile=$(read_kv "$site_file" MOBILE_INGEST_ENABLED)
        if [[ -z $slug ]] || ! valid_slug "$slug"; then
            continue
        fi
        render_site_caddyfile "$slug" "${display:-OSCAR Site ($slug)}" "${trusted:-true}" "${m_mode:-false}" "$m_reason" "$m_allow" "${m_mobile:-false}"
    done
    if [[ -f $academy_file && ! -L $academy_file ]]; then
        render_academy_caddyfile
    fi
}

render_portal_html() {
    local hub_domain
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    # Render HTML entirely in Python using html.escape(..., quote=True) and literal
    # string substitution (never awk -v, which decodes \x3c escape sequences).
    python3 - \
        "$repo_root/templates/hub-portal.html.tmpl" \
        "$portal_dir/index.html" \
        "$sites_dir" \
        "$academy_file" \
        "$hub_domain" \
        "$HEADSCALE_VERSION" \
        "$TAILSCALE_VERSION" \
        "$CADDY_VERSION" \
        "$AUTHENTIK_VERSION" \
        "$POSTGRES_VERSION" <<'PY'
import html, json, os, pathlib, re, sys

tmpl_path, out_path, sites_dir, academy_path_str, hub_domain, v_hs, v_ts, v_caddy, v_ak, v_pg = sys.argv[1:11]
slug_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?\Z")
esc_dom = html.escape(hub_domain, quote=True)

academy_block = ""
academy_path = pathlib.Path(academy_path_str)
if academy_path.is_file() and not academy_path.is_symlink():
    try:
        ac_data = json.loads(academy_path.read_text(encoding="utf-8"))
    except Exception:
        ac_data = None
    if isinstance(ac_data, dict) and ac_data.get("enabled"):
        ac_slug = str(ac_data.get("slug") or "academy").strip().lower()
        if slug_re.match(ac_slug):
            ac_display = str(ac_data.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy"
            if "personal isolated sandbox" in ac_display.lower():
                ac_title = ac_display
            else:
                ac_title = f"{ac_display} (Personal Isolated Sandbox)"
            esc_ac_title = html.escape(ac_title, quote=True)
            academy_block = (
                f'      <article class="card academy-card">\n'
                f'        <h3>{esc_ac_title}</h3>\n'
                f'        <p class="sub">Launch your own private, collision-free OSCAR training sandbox with guided labs and zero impact on operational lanes.</p>\n'
                f'        <div class="slug">{ac_slug}.{esc_dom}</div>\n'
                f'        <div class="actions">\n'
                f'          <a class="btn btn-sandbox" href="https://{ac_slug}.{esc_dom}/">Launch OSCAR Academy</a>\n'
                f'        </div>\n'
                f'      </article>\n'
            )

cards = []
sites_path = pathlib.Path(sites_dir)
if sites_path.is_dir():
    for sf in sorted(sites_path.glob("*.env")):
        if sf.is_symlink() or not sf.is_file():
            continue
        kv = {}
        for line in sf.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        slug = kv.get("SITE_SLUG", "").lower()
        if not slug or not slug_re.match(slug):
            continue
        display = kv.get("SITE_DISPLAY_NAME") or f"OSCAR Site ({slug})"
        esc_display = html.escape(display, quote=True)
        cards.append(
            f'        <article class="card">\n'
            f'          <h3>{esc_display}</h3>\n'
            f'          <div class="slug">{slug}.{esc_dom}</div>\n'
            f'          <div class="actions">\n'
            f'            <a class="btn btn-primary" href="https://{slug}.{esc_dom}/">Open Live Console</a>\n'
            f'            <a class="btn btn-sandbox" href="https://{slug}-sandbox.{esc_dom}/">Practice Sandbox</a>\n'
            f'            <a class="btn btn-secondary" href="https://{slug}.{esc_dom}/video-guides/index.html#34-start-training-sandbox-and-academy">Sandbox Video #34</a>\n'
            f'          </div>\n'
            f'        </article>'
        )

if cards:
    cards_block = '      <div class="grid">\n' + "\n".join(cards) + '\n      </div>'
else:
    cards_block = '      <div class="empty">No OSCAR sites registered yet. Run <code>sudo ./oscar-hub.sh add-site north-gate --display-name "North Gate Portal"</code> on the Hub server.</div>'

tmpl = pathlib.Path(tmpl_path).read_text(encoding="utf-8")
rendered = (
    tmpl.replace("__ACADEMY_CARD_HTML__\n", academy_block)
    .replace("__ACADEMY_CARD_HTML__", academy_block)
    .replace("__SITE_CARDS_HTML__", cards_block)
    .replace("__HUB_DOMAIN__", esc_dom)
    .replace("__HEADSCALE_VERSION__", html.escape(v_hs, quote=True))
    .replace("__TAILSCALE_VERSION__", html.escape(v_ts, quote=True))
    .replace("__CADDY_VERSION__", html.escape(v_caddy, quote=True))
    .replace("__AUTHENTIK_VERSION__", html.escape(v_ak, quote=True))
    .replace("__POSTGRES_VERSION__", html.escape(v_pg, quote=True))
)
tmp = f"{out_path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(rendered)
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)
PY
}

reload_caddy_if_running() {
    local dry_run=$1
    if [[ $dry_run == true ]]; then
        info "[dry-run] Would reload Caddy zero-downtime configuration."
        return 0
    fi
    if run_compose ps --status running --services 2>/dev/null | grep -Fxq caddy; then
        run_compose exec -T caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
        run_compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
    fi
}

detect_live_postgres_major() {
    local pg_ver=""
    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq authentik-postgres; then
            pg_ver=$(run_compose exec -T authentik-postgres sh -c 'cat /var/lib/postgresql/data/PG_VERSION 2>/dev/null || true' | tr -dc '0-9' || true)
        fi
    fi
    printf '%s' "$pg_ver"
}

publish_host_status() {
    [[ -f $config_file ]] || return 0
    mkdir -p "$console_dir" "$console_staging_dir" "$console_data_dir"

    local agent_active="false"
    if [[ ${OSCAR_HUB_IN_AGENT:-0} == 1 ]]; then
        agent_active="true"
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet oscar-hub-agent.path 2>/dev/null; then
        agent_active="true"
    fi

    local containers_raw="[]" nodes_raw="[]" live_pg="" git_commit="" git_branch="" git_date="" hub_ts_ip=""
    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        containers_raw=$(run_compose ps --format json 2>/dev/null || printf '[]')
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq headscale; then
            nodes_raw=$(run_compose exec -T headscale headscale nodes list -o json 2>/dev/null || printf '[]')
        fi
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq hub-tailscale; then
            local ts_cid=""
            ts_cid=$(run_compose ps -q hub-tailscale 2>/dev/null | head -n 1 || true)
            if [[ -n $ts_cid ]]; then
                hub_ts_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$ts_cid" 2>/dev/null | awk '{print $1}' || true)
            fi
        fi
        live_pg=$(detect_live_postgres_major)
    fi
    if command -v git >/dev/null 2>&1 && [[ -d "$repo_root/.git" ]]; then
        git_commit=$(git -C "$repo_root" rev-parse --short=12 HEAD 2>/dev/null || true)
        git_branch=$(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
        git_date=$(git -C "$repo_root" log -1 --format=%cI HEAD 2>/dev/null || true)
    fi

    python3 - "$agent_active" "$containers_raw" "$nodes_raw" "$live_pg" "$git_commit" "$git_branch" "$git_date" "$state_dir" "$backups_dir" "$academy_file" "$academy_secrets_dir" "$hub_ts_ip" <<'PY' \
        | safe_atomic_write_console_file "$console_data_dir" "status.json" 0640 0 10003
import concurrent.futures, datetime as dt, json, os, pathlib, re, shutil, socket, struct, sys, urllib.parse

agent_str, containers_raw, nodes_raw, live_pg, git_commit, git_branch, git_date, state_dir, backups_dir, academy_file_path, academy_secrets_dir_path, hub_ts_ip = sys.argv[1:13]
backup_re = re.compile(r"^oscar-hub-backup-[0-9]{8}T[0-9]{6}Z\.tar\.gz(\.enc)?\Z")
slug_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?\Z")
node_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
sec_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.txt\Z")


def _read_http_json_response(sock: socket.socket, max_bytes: int = 16384) -> dict | None:
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        data = sock.recv(min(4096, max_bytes - total))
        if not data:
            break
        chunks.append(data)
        total += len(data)
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        return None
    head = raw[:sep].decode("latin-1", errors="replace")
    body = raw[sep + 4 :]
    first_line = head.splitlines()[0] if head else ""
    parts = first_line.split()
    if len(parts) < 2 or parts[1] != "200":
        return None
    if "transfer-encoding: chunked" in head.lower():
        decoded = bytearray()
        pos = 0
        while pos < len(body):
            crlf = body.find(b"\r\n", pos)
            if crlf < 0:
                break
            try:
                chunk_len = int(body[pos:crlf].split(b";", 1)[0].strip(), 16)
            except ValueError:
                return None
            if chunk_len == 0:
                break
            start = crlf + 2
            end = start + chunk_len
            if end > len(body):
                break
            decoded.extend(body[start:end])
            pos = end + 2
        body = bytes(decoded)
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _socks5_connect(proxy_host: str, proxy_port: int, target_host: str, target_port: int, timeout: float = 2.5) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            raise OSError("SOCKS5 auth negotiation failed")
        host_bytes = target_host.encode("ascii")
        if len(host_bytes) > 255:
            raise ValueError("target host too long")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        sock.sendall(req)
        hdr = sock.recv(4)
        if len(hdr) < 4 or hdr[0] != 5 or hdr[1] != 0:
            raise OSError("SOCKS5 connect rejected")
        atyp = hdr[3]
        if atyp == 1:
            sock.recv(6)
        elif atyp == 3:
            ln = sock.recv(1)
            if ln:
                sock.recv(ln[0] + 2)
        elif atyp == 4:
            sock.recv(18)
        return sock
    except Exception:
        sock.close()
        raise


def _sanitize_academy_live(raw: dict | None) -> dict | None:
    if not isinstance(raw, dict):
        return None
    try:
        active = int(raw.get("activeSessions", -1))
        eff_max = int(raw.get("effectiveMaxSessions", raw.get("maxSessions", -1)))
        cfg_max = int(raw.get("configuredMaxSessions", eff_max))
        waiting = int(raw.get("waitingCount", 0))
    except (TypeError, ValueError):
        return None
    if active < 0 or eff_max < 1 or cfg_max < 1 or waiting < 0:
        return None
    drain_reason = "".join(ch for ch in str(raw.get("drainReason") or "") if ord(ch) >= 32 and ord(ch) != 127).strip()[:160]
    version = "".join(ch for ch in str(raw.get("version") or "") if ord(ch) >= 32 and ord(ch) != 127).strip()[:32]
    return {
        "activeSessions": active,
        "effectiveMaxSessions": eff_max,
        "configuredMaxSessions": cfg_max,
        "waitingCount": waiting,
        "draining": bool(raw.get("draining", False)),
        "drainReason": drain_reason,
        "orgSopConfigured": bool(raw.get("orgSopConfigured", False)),
        "version": version,
    }


def _parse_override_pool_urls() -> tuple[dict[str, str], str]:
    per_node: dict[str, str] = {}
    fallback = ""
    raw_multi = os.environ.get("OSCAR_HUB_ACADEMY_POOL_URLS", "").strip()
    if raw_multi:
        for token in raw_multi.split(","):
            tok = token.strip()
            if not tok:
                continue
            if "=" in tok and not tok.startswith("http://"):
                nid, u = tok.split("=", 1)
                nid = nid.strip().lower()
                u = u.strip()
                if node_re.match(nid) and u:
                    per_node[nid] = u
            elif not fallback:
                fallback = tok
    raw_single = os.environ.get("OSCAR_HUB_ACADEMY_POOL_URL", "").strip()
    if raw_single and not fallback:
        fallback = raw_single
    return per_node, fallback


def _poll_one_academy_node(node: dict, override_url: str) -> dict:
    nid = node["id"]
    base = {
        "id": nid,
        "displayName": node["displayName"],
        "mode": node["mode"],
        "nodeName": node["nodeName"],
        "localUpstream": node["localUpstream"],
        "reachable": False,
    }
    sec_name = node["secretFile"]
    if not sec_re.match(sec_name) or ".." in sec_name:
        return base
    sec_path = pathlib.Path(academy_secrets_dir_path) / sec_name
    if not sec_path.is_file() or sec_path.is_symlink():
        return base
    try:
        secret = sec_path.read_text(encoding="utf-8").strip()
    except OSError:
        return base
    if not secret or any(c in secret for c in "\r\n"):
        return base

    sock: socket.socket | None = None
    try:
        if override_url:
            parsed = urllib.parse.urlparse(override_url)
            if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
                return base
            port = parsed.port or 80
            path = parsed.path or "/_academy/api/pool"
            host_hdr = f"{parsed.hostname}:{port}"
            sock = socket.create_connection((parsed.hostname, port), timeout=2.5)
            sock.settimeout(2.5)
        elif node["mode"] == "local-upstream":
            upstream = node["localUpstream"]
            if ":" not in upstream:
                return base
            up_host, up_port_s = upstream.rsplit(":", 1)
            up_port = int(up_port_s)
            path = "/_academy/api/pool"
            host_hdr = f"{up_host}:{up_port}"
            sock = socket.create_connection((up_host, up_port), timeout=2.5)
            sock.settimeout(2.5)
        else:
            if not hub_ts_ip:
                return base
            node_name = node["nodeName"]
            if not node_re.match(node_name):
                return base
            target_host = f"{node_name}.oscar.internal"
            target_port = 18445
            path = "/_academy/api/pool"
            host_hdr = f"{target_host}:{target_port}"
            sock = _socks5_connect(hub_ts_ip, 1055, target_host, target_port, timeout=2.5)

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"X-Oscar-Academy-Secret: {secret}\r\n"
            f"Accept: application/json\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        sanitized = _sanitize_academy_live(_read_http_json_response(sock))
        if sanitized is None:
            return base
        out = dict(base)
        out["reachable"] = True
        out.update(sanitized)
        return out
    except Exception:
        return base
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _fetch_academy_live() -> dict | None:
    ac_path = pathlib.Path(academy_file_path)
    if not ac_path.is_file() or ac_path.is_symlink():
        return None
    try:
        meta = json.loads(ac_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(meta, dict) or not meta.get("enabled"):
        return None
    slug = str(meta.get("slug") or "academy").strip().lower()
    if not slug_re.match(slug):
        return None

    raw_nodes = meta.get("nodes") if isinstance(meta.get("nodes"), list) and len(meta.get("nodes")) > 0 else [{
        "id": str(meta.get("nodeName") or slug).strip().lower() if str(meta.get("mode") or "tunnel").lower() == "tunnel" else slug,
        "displayName": str(meta.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy",
        "mode": str(meta.get("mode") or "tunnel").strip().lower(),
        "nodeName": str(meta.get("nodeName") or "oscar-academy").strip().lower(),
        "localUpstream": str(meta.get("localUpstream") or "").strip(),
        "secretFile": f"{slug}.txt",
    }]
    cfg_nodes: list[dict] = []
    for idx, n in enumerate(raw_nodes):
        if not isinstance(n, dict):
            continue
        mode = str(n.get("mode") or "tunnel").strip().lower()
        if mode not in ("tunnel", "local-upstream"):
            mode = "tunnel"
        nid = str(n.get("id") or n.get("nodeName") or (slug if idx == 0 else f"node-{idx+1}")).strip().lower()
        if not node_re.match(nid):
            continue
        cfg_nodes.append({
            "id": nid,
            "displayName": str(n.get("displayName") or nid).strip(),
            "mode": mode,
            "nodeName": str(n.get("nodeName") or nid).strip().lower() if mode == "tunnel" else "",
            "localUpstream": str(n.get("localUpstream") or "").strip() if mode == "local-upstream" else "",
            "secretFile": str(n.get("secretFile") or (f"{slug}.txt" if idx == 0 else f"node-{nid}.txt")).strip(),
        })
    if not cfg_nodes:
        return None

    per_node_override, single_override = _parse_override_pool_urls()

    def _override_for(n: dict) -> str:
        if n["id"] in per_node_override:
            return per_node_override[n["id"]]
        if n["nodeName"] and n["nodeName"] in per_node_override:
            return per_node_override[n["nodeName"]]
        if len(cfg_nodes) == 1 and single_override:
            return single_override
        return ""

    results: list[dict] = []
    if len(cfg_nodes) == 1:
        results.append(_poll_one_academy_node(cfg_nodes[0], _override_for(cfg_nodes[0])))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(cfg_nodes))) as pool:
            futs = [pool.submit(_poll_one_academy_node, n, _override_for(n)) for n in cfg_nodes]
            for fut in futs:
                try:
                    results.append(fut.result(timeout=4.0))
                except Exception:
                    pass

    reachable = [r for r in results if r.get("reachable")]
    if not reachable:
        return None

    open_list = [r for r in reachable if not r.get("draining")]
    draining_list = [r for r in reachable if r.get("draining")]
    healthy_nodes = len(reachable)
    open_nodes = len(open_list)
    draining_nodes = len(draining_list)
    pool_draining = healthy_nodes > 0 and open_nodes == 0

    active_total = sum(int(r.get("activeSessions", 0)) for r in reachable)
    if open_nodes > 0:
        eff_max_total = sum(int(r.get("effectiveMaxSessions", 0)) for r in open_list) + sum(
            int(r.get("activeSessions", 0)) for r in draining_list
        )
    else:
        eff_max_total = sum(int(r.get("effectiveMaxSessions", 0)) for r in draining_list)
    eff_max_total = max(1, eff_max_total)
    cfg_max_total = max(1, sum(int(r.get("configuredMaxSessions", 0)) for r in reachable))
    waiting_total = sum(int(r.get("waitingCount", 0)) for r in reachable)
    drain_reason = ""
    if pool_draining:
        drain_reason = next((str(r.get("drainReason") or "") for r in draining_list if r.get("drainReason")), "")
    org_sop = any(bool(r.get("orgSopConfigured", False)) for r in reachable)
    version = next((str(r.get("version") or "") for r in reachable if r.get("version")), "")

    return {
        "activeSessions": active_total,
        "effectiveMaxSessions": eff_max_total,
        "configuredMaxSessions": cfg_max_total,
        "waitingCount": waiting_total,
        "draining": pool_draining,
        "drainReason": drain_reason,
        "orgSopConfigured": org_sop,
        "version": version,
        "totalNodes": len(cfg_nodes),
        "healthyNodes": healthy_nodes,
        "openNodes": open_nodes,
        "drainingNodes": draining_nodes,
        "nodes": results,
    }

containers = []
raw_c = containers_raw.strip()
if raw_c:
    try:
        parsed = json.loads(raw_c)
        rows = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        rows = []
        for line in raw_c.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    for r in rows:
        if isinstance(r, dict):
            containers.append({
                "name": r.get("Name", ""),
                "service": r.get("Service", ""),
                "state": r.get("State", ""),
                "health": r.get("Health", ""),
                "status": r.get("Status", ""),
            })

wg_nodes = []
try:
    parsed_n = json.loads(nodes_raw.strip() or "[]") or []
    for n in parsed_n:
        if not isinstance(n, dict):
            continue
        ips = n.get("ip_addresses") or n.get("ipAddresses") or []
        ipv4 = next((ip for ip in ips if "." in str(ip)), "")
        last_seen = n.get("last_seen") or n.get("lastSeen") or ""
        if isinstance(last_seen, dict) and "seconds" in last_seen:
            last_seen = dt.datetime.fromtimestamp(int(last_seen["seconds"]), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        wg_nodes.append({
            "id": n.get("id"),
            "name": n.get("name", ""),
            "givenName": n.get("given_name") or n.get("givenName") or "",
            "online": bool(n.get("online", False)),
            "ipv4": ipv4,
            "lastSeen": str(last_seen),
        })
except Exception:
    pass

backups = []
bpath = pathlib.Path(backups_dir)
if bpath.is_dir() and not bpath.is_symlink():
    for entry in sorted(bpath.glob("oscar-hub-backup-*"), reverse=True):
        if entry.is_symlink() or not entry.is_file() or not backup_re.match(entry.name):
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        backups.append({
            "filename": entry.name,
            "sizeBytes": st.st_size,
            "createdAt": dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "encrypted": entry.name.endswith(".tar.gz.enc"),
            "downloadable": entry.name.endswith(".tar.gz.enc"),
        })

ram_total_mib = 0
ram_used_mib = 0
try:
    mem = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(":")] = int(parts[1])
    total_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get("MemAvailable", 0)
    ram_total_mib = round(total_kb / 1024)
    ram_used_mib = round(max(0, total_kb - avail_kb) / 1024)
except Exception:
    pass

disk_avail_gib = 0
disk_used_pct = 0
try:
    du = shutil.disk_usage(state_dir if os.path.exists(state_dir) else "/")
    disk_avail_gib = round(du.free / (1024 ** 3), 1)
    disk_used_pct = round((du.used / du.total) * 100) if du.total else 0
except Exception:
    pass

payload = {
    "agentActive": agent_str == "true",
    "updatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "containers": containers,
    "wireguardNodes": wg_nodes,
    "backups": backups,
    "resources": {
        "ramUsedMiB": ram_used_mib,
        "ramTotalMiB": ram_total_mib,
        "diskAvailGiB": disk_avail_gib,
        "diskUsedPct": disk_used_pct,
    },
    "git": {
        "commit": git_commit,
        "branch": git_branch,
        "commitDate": git_date,
    },
    "livePostgresMajor": int(live_pg) if live_pg.isdigit() else None,
}
academy_live = _fetch_academy_live()
if academy_live is not None:
    payload["academyLive"] = academy_live
print(json.dumps(payload, indent=2))
PY
}

ensure_headscale_user_id() {
    local username=$1 users_json uid
    users_json=$(run_compose exec -T headscale headscale users list -o json)
    uid=$(python3 - "$users_json" "$username" <<'PY'
import json, sys
users = json.loads(sys.argv[1] or "[]") or []
target = sys.argv[2]
for u in users:
    if u.get("name") == target:
        print(u["id"])
        break
PY
)
    if [[ -n $uid ]]; then
        printf '%s\n' "$uid"
        return 0
    fi
    run_compose exec -T headscale headscale users create "$username" -o json \
        | python3 -c "import json, sys; print(json.load(sys.stdin)['id'])"
}

select_deletable_site_headscale_nodes() {
    local nodes_json=$1 hostname=$2
    python3 - "$nodes_json" "$hostname" <<'PY'
import json, sys

nodes = json.loads(sys.argv[1] or "[]") or []
target = str(sys.argv[2] or "").strip()
if not target.startswith("oscar-") or target == "oscar-hub-gateway":
    sys.exit(0)

for n in nodes:
    if not isinstance(n, dict):
        continue
    all_tags = set()
    for key in ("forced_tags", "valid_tags", "forcedTags", "validTags", "tags"):
        val = n.get(key)
        if isinstance(val, list):
            all_tags.update(str(t) for t in val)
    # Never delete the Hub gateway node or any non-site node
    if "tag:oscar-hub-gateway" in all_tags or "tag:oscar-hub" in all_tags:
        continue
    if "tag:oscar-site" not in all_tags:
        continue
    user_obj = n.get("user")
    if isinstance(user_obj, dict):
        uname = str(user_obj.get("name") or "")
        if uname and uname != "oscar-sites":
            continue
    node_name = str(n.get("name") or "")
    given_name = str(n.get("given_name") or n.get("givenName") or "")
    if node_name == "oscar-hub-gateway" or given_name == "oscar-hub-gateway":
        continue
    if node_name == target or given_name == target:
        print(n["id"])
PY
}

delete_headscale_nodes_by_hostname() {
    local hostname=$1 nodes_json node_id
    if [[ $hostname == "oscar-hub-gateway" || $hostname != oscar-* ]]; then
        fail "Refusing to delete protected or non-site Headscale node '$hostname'."
    fi
    nodes_json=$(run_compose exec -T headscale headscale nodes list -o json 2>/dev/null || printf '[]')
    while IFS= read -r node_id; do
        [[ -n $node_id ]] || continue
        info "Removing Headscale node id=$node_id (hostname=$hostname)..."
        run_compose exec -T headscale headscale nodes delete -i "$node_id" --force >/dev/null
    done < <(select_deletable_site_headscale_nodes "$nodes_json" "$hostname")
}

select_deletable_academy_headscale_nodes() {
    local nodes_json=$1 hostname=$2
    python3 - "$nodes_json" "$hostname" <<'PY'
import json, sys

nodes = json.loads(sys.argv[1] or "[]") or []
target = str(sys.argv[2] or "").strip().lower()
if not target or target in ("oscar-hub-gateway", "hub-gateway"):
    sys.exit(0)

for n in nodes:
    if not isinstance(n, dict):
        continue
    all_tags = set()
    for key in ("forced_tags", "valid_tags", "forcedTags", "validTags", "tags"):
        val = n.get(key)
        if isinstance(val, list):
            all_tags.update(str(t) for t in val)
    # Never delete the Hub gateway node or any operational site node
    if "tag:oscar-hub-gateway" in all_tags or "tag:oscar-hub" in all_tags or "tag:oscar-site" in all_tags:
        continue
    if "tag:oscar-academy" not in all_tags:
        continue
    user_obj = n.get("user")
    if isinstance(user_obj, dict):
        uname = str(user_obj.get("name") or "")
        if uname and uname != "oscar-academy":
            continue
    node_name = str(n.get("name") or "").lower()
    given_name = str(n.get("given_name") or n.get("givenName") or "").lower()
    if node_name == "oscar-hub-gateway" or given_name == "oscar-hub-gateway":
        continue
    if node_name == target or given_name == target:
        print(n["id"])
PY
}

delete_headscale_academy_nodes_by_hostname() {
    local hostname=$1 nodes_json node_id
    if [[ -z $hostname || $hostname == "oscar-hub-gateway" || $hostname == "hub-gateway" ]]; then
        fail "Refusing to delete protected or empty Headscale node '$hostname'."
    fi
    nodes_json=$(run_compose exec -T headscale headscale nodes list -o json 2>/dev/null || printf '[]')
    while IFS= read -r node_id; do
        [[ -n $node_id ]] || continue
        info "Removing Headscale Academy node id=$node_id (hostname=$hostname)..."
        run_compose exec -T headscale headscale nodes delete -i "$node_id" --force >/dev/null
    done < <(select_deletable_academy_headscale_nodes "$nodes_json" "$hostname")
}

usage() {
    cat <<'EOF'
Usage: ./oscar-hub.sh <command> [options]

OSCAR Federation Hub — Self-Hosted Zero-Trust Network Access (Docker Compose)
Stack: Headscale (WireGuard mesh + embedded DERP) + Caddy (HTTPS) + Authentik (SSO/Passkeys) + Hub Control Center UI

Commands:
  install-prereqs  Install Docker Engine & Compose v2 on Ubuntu/Debian (run as root)

  init             Initialize secrets, configs, strict WireGuard ACL, Hub UI, and host agent
                   Options:
                     --domain <hub.example.org>      Base Hub domain (required)
                     --admin-email <admin@org.tld>   ACME TLS & Authentik bootstrap email (default: admin@<domain>)
                     --public-ip <ipv4>              Optional public IPv4 hint for embedded DERP relay
                     --bind-address <ip>             Caddy bind address (default: 0.0.0.0)
                     --dry-run                       Render configs/secrets without calling Docker

  add-site         Register an OSCAR site, reload Caddy zero-downtime, and mint a scoped enrollment key
                   Options:
                     <site-slug>                     DNS-safe slug (e.g. north-gate -> north-gate.<domain>)
                     --display-name "<Label>"        Human-readable site title
                     --expire-in <duration>          Enrollment key lifetime (default: 24h; e.g. 12h, 24h, 7d)
                     --with-trusted-headers          Enable zero-click Authentik header SSO (default: ON)
                     --no-trusted-headers            Disable tunnel shared-secret header injection (OIDC only)
                     --mobile-ingest                 Enable opt-in L7 route for OSCAR-MIKE phone uploads (default: OFF)
                     --no-mobile-ingest              Disable opt-in L7 route for OSCAR-MIKE phone uploads
                     --rotate-tunnel-secret          Rotate this site's dedicated per-site tunnel shared secret
                     --no-mint-key                   Update Caddy route in place without minting a new WireGuard key
                     --dry-run                       Render configs without invoking Docker/Headscale

  remove-site      Revoke a site's WireGuard node in Headscale and remove its Caddy routes
                   Options:
                     <site-slug>                     Site slug to remove
                     --dry-run                       Preview removal without invoking Docker/Headscale

  add-academy      Publish Multi-Tenant OSCAR Academy (Personal Isolated Sandbox) via Authentik forward-auth
                   Options:
                     --slug <slug>                   Subdomain slug (default: academy -> academy.<domain>)
                     --display-name "<Label>"        Human-readable title (default: "OSCAR Academy")
                     --node-name <hostname>          WireGuard node name in tunnel mode (default: oscar-academy)
                     --local-upstream <host:port>    Direct local/LAN upstream instead of WireGuard tunnel
                     --expire-in <duration>          Tunnel enrollment key lifetime (default: 24h)
                     --rotate-secret                 Rotate the dedicated 32-byte per-academy shared secret
                     --no-mint-key                   Update Caddy route without minting a new WireGuard key
                     --quiet                         Suppress verbose instructions and file-path hints
                     --dry-run                       Render configs/secrets without invoking Docker/Headscale

  remove-academy   Remove OSCAR Academy route, metadata, per-academy secret, and WireGuard node
                   Options:
                     --slug <slug>                   Academy slug (default: configured slug or academy)
                     --quiet                         Suppress informational output
                     --dry-run                       Preview removal without invoking Docker/Headscale

  academy-status   Show OSCAR Academy enabled/disabled status, URL, upstream mode, and peer health
                   Options:
                     --json                          Emit machine-readable JSON status

  academy-node-add Add an OSCAR Academy node to the multi-node load-aware sticky pool (activates academy-router)
                   Options:
                     --node-name <hostname>          Unique node ID / WireGuard MagicDNS name (required)
                     --display-name "<Label>"        Human-readable node label (default: node name)
                     --local-upstream <host:port>    Direct local/LAN upstream instead of WireGuard tunnel
                     --expire-in <duration>          Tunnel enrollment key lifetime (default: 24h)
                     --no-mint-key                   Add node without minting a WireGuard key
                     --json                          Emit machine-readable JSON output
                     --dry-run                       Render configs/secrets without invoking Docker/Headscale

  academy-node-remove Remove an OSCAR Academy node from a multi-node pool (refuses to remove the last node)
                   Options:
                     <node-name>                     Node ID to remove (required)
                     --yes                           Confirm non-interactively
                     --dry-run                       Preview removal without invoking Docker/Headscale

  academy-list     List all configured OSCAR Academy pool nodes, WireGuard peer status, and live seat metrics
                   Options:
                     --json                          Emit machine-readable JSON list

  maintenance      Toggle per-site or Academy Testing / Maintenance Mode (non-Hub-Admins see 503; Hub Admins bypass)
                   Usage:
                     maintenance on <slug> [--reason "..."] [--allow-users "u1,u2"] [--dry-run]
                     maintenance off <slug> [--dry-run]
                     maintenance status [slug]

  invite-user      Create/update an Authentik user, assign OSCAR role group, and print a 2-step Passkey + Video #34 email
                   Options:
                     <username>                      Lowercase username (e.g. j.rivera)
                     --email <user@org.tld>          User email address (required)
                     --role <role>                   admin | operator | viewer (default: operator)
                     --group <group>                 oscar-admins | oscar-operators | oscar-viewers
                     --name "<Full Name>"            Display name (default: username)
                     --site <site-slug>              Site slug for the Video Guide #34 direct link (default: first site)
                     --dry-run                       Preview API action without contacting Authentik

  apply-acl        Re-apply state/headscale/config/acl.hujson to Headscale
  status           Show container health, connected WireGuard sites, URLs, and pinned versions
  backup           Create an atomic encrypted backup of Authentik DB, Headscale DB, and state/
                   Options:
                     --output <dir>                  Output directory (default: <state>/backups)
                     --passphrase-file <file>        Optional passphrase/key file (default: <state>/secrets/hub-backup-key.txt)
                     --unencrypted                   Write root-only 0600 unencrypted .tar.gz archive (not browser-downloadable)
  restore          Restore Authentik DB, Headscale state, and Hub config from a backup archive
                   Options:
                     <archive.tar.gz[.enc]>          Backup archive path (required)
                     --passphrase-file <file>        Optional passphrase/key file for .tar.gz.enc archives
                     --no-safety-backup              Skip automatic pre-restore emergency snapshot
  check-updates    Compare pinned versions.env tags against latest upstream GitHub releases
  upgrade          Run breaking-change guards, back up the Hub, pull pinned images, upgrade, and auto-rollback on failure
                   Options:
                     --pull                          Fast-forward git pull signature-verified ORNL Hub changes before upgrading
                     --allow-unsigned                Break-glass override to permit --pull without cryptographic git signature verification
                     --skip-backup                   Skip automatic pre-upgrade backup
                     --allow-major-postgres          Override PostgreSQL major-version guard (advanced)
                     --dry-run                       Preview upgrade and run pre-flight compatibility checks only
  install-agent    Install & enable the hardened systemd host agent for the Hub Control Center UI (run as root)
  agent-tick       Process queued UI operations and refresh Hub Control Center status (invoked by systemd)
EOF
}

cmd_install_prereqs() {
    [[ $(id -u) -eq 0 ]] || fail "install-prereqs must be run as root (sudo ./oscar-hub.sh install-prereqs)."
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        info "Docker Engine and Compose v2 are already installed: $(docker --version)"
        return 0
    fi
    info "Installing official Docker Engine + Compose v2..."
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg python3 >/dev/null
    install -m 0755 -d /etc/apt/keyrings
    if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
        curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
    fi
    local codename arch
    # shellcheck disable=SC1091
    codename=$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-noble}")
    arch=$(dpkg --print-architecture)
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' \
        "$arch" "$codename" >/etc/apt/sources.list.d/docker.list
    chmod 0644 /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
    systemctl enable --now docker
    info "Installed: $(docker --version) / $(docker compose version)"
}

cmd_install_agent() {
    require_initialized
    [[ $(id -u) -eq 0 ]] || fail "install-agent must be run as root (sudo ./oscar-hub.sh install-agent)."
    verify_repo_ownership_when_root
    command -v systemctl >/dev/null 2>&1 || fail "systemd is required to install oscar-hub-agent."
    load_versions
    sync_console_runtime_files

    cat >"$systemd_dir/oscar-hub-agent.service" <<EOF
[Unit]
Description=OSCAR Federation Hub Host Maintenance Agent
After=docker.service

[Service]
Type=oneshot
TimeoutStartSec=1800
UMask=0077
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
Environment=OSCAR_HUB_STATE_DIR=$state_dir
Environment=OSCAR_HUB_IN_AGENT=1
ExecStart=/bin/bash $repo_root/oscar-hub.sh agent-tick
EOF

    cat >"$systemd_dir/oscar-hub-agent.path" <<EOF
[Unit]
Description=Watch OSCAR Federation Hub UI Operation Queue

[Path]
DirectoryNotEmpty=$console_queue_dir
PathChanged=$console_queue_dir
Unit=oscar-hub-agent.service

[Install]
WantedBy=multi-user.target
EOF

    cat >"$systemd_dir/oscar-hub-agent.timer" <<EOF
[Unit]
Description=Refresh OSCAR Federation Hub Live Telemetry

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=2s

[Install]
WantedBy=timers.target
EOF

    chmod 0644 "$systemd_dir/oscar-hub-agent.service" \
        "$systemd_dir/oscar-hub-agent.path" \
        "$systemd_dir/oscar-hub-agent.timer"
    systemctl daemon-reload
    systemctl enable --now oscar-hub-agent.path >/dev/null 2>&1 || true
    systemctl restart oscar-hub-agent.path >/dev/null 2>&1 || true
    systemctl enable --now oscar-hub-agent.timer >/dev/null 2>&1 || true
    OSCAR_HUB_IN_AGENT=1 publish_host_status
    info "Installed and activated oscar-hub-agent (.path + .timer)."
}

cmd_agent_tick() {
    require_initialized
    verify_repo_ownership_when_root
    load_versions
    mkdir -p "$console_dir" "$console_staging_dir" "$console_data_dir" "$console_jobs_dir" "$console_queue_dir"
    chmod 0700 "$console_staging_dir"
    if [[ $(id -u) -eq 0 ]]; then
        chown -h 0:0 "$console_staging_dir"
    fi

    exec 9>"$console_dir/.agent.lock"
    if ! flock -n 9; then
        return 0
    fi

    # Scrub any minted enrollment keys older than 5 minutes and prune job results > 24h.
    # Uses O_DIRECTORY|O_NOFOLLOW + root-only .staging + fchown/fchmod + renameat so
    # UID 10003 symlinks inside jobs/ can never redirect root reads/writes/chowns.
    python3 - "$console_dir" "$console_staging_dir" "$console_jobs_dir" <<'PY'
import json, os, re, secrets, stat, sys, time

console_dir, stage_dir, jobs_dir = sys.argv[1:4]
job_file_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.result\.json\Z")

def open_dir_nofollow(base: str, rel: str) -> int:
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in [p for p in rel.split(os.sep) if p and p != "."]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

try:
    stage_fd = open_dir_nofollow(console_dir, os.path.relpath(stage_dir, console_dir))
    jobs_fd = open_dir_nofollow(console_dir, os.path.relpath(jobs_dir, console_dir))
except OSError:
    sys.exit(0)

now = time.time()
try:
    for entry in os.scandir(jobs_fd):
        name = entry.name
        if not name.endswith(".result.json"):
            continue
        try:
            lst = os.lstat(name, dir_fd=jobs_fd)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                # Reject/remove symlinks planted in container-writable jobs/
                if stat.S_ISLNK(lst.st_mode):
                    os.unlink(name, dir_fd=jobs_fd)
                continue
            if not job_file_re.match(name) or ".." in name:
                continue
            age = now - lst.st_mtime
            if age > 86400:
                os.unlink(name, dir_fd=jobs_fd)
                continue
            if age > 300 and lst.st_size <= 1_048_576:
                rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=jobs_fd)
                try:
                    rst = os.fstat(rfd)
                    if not stat.S_ISREG(rst.st_mode) or rst.st_size > 1_048_576:
                        continue
                    with os.fdopen(rfd, "r", encoding="utf-8") as fh:
                        rfd = -1
                        data = json.load(fh)
                finally:
                    if rfd >= 0:
                        os.close(rfd)
                res = data.get("result") if isinstance(data, dict) else None
                if isinstance(res, dict) and res.get("enrollmentKey"):
                    res.pop("enrollmentKey", None)
                    res["enrollmentKeyExpiredFromUi"] = True
                    encoded = (json.dumps(data, indent=2) + "\n").encode("utf-8")
                    tmp_name = f".scrub-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                    wfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
                    try:
                        os.write(wfd, encoded)
                        os.fsync(wfd)
                        os.fchmod(wfd, 0o640)
                        if os.geteuid() == 0:
                            os.fchown(wfd, 10003, 10003)
                    finally:
                        os.close(wfd)
                    os.replace(tmp_name, name, src_dir_fd=stage_fd, dst_dir_fd=jobs_fd)
        except Exception:
            pass
finally:
    os.close(jobs_fd)
    os.close(stage_fd)
PY

    # Prune expired or already-enrolled single-use site & academy enrollment keys on disk (L-11)
    python3 - "$sites_dir" "$academy_file" "$tokens_dir" "$console_data_dir/status.json" <<'PY'
import json, os, pathlib, time

sites_dir, academy_path, tokens_dir, status_path = [pathlib.Path(p) for p in os.sys.argv[1:5]]
if not tokens_dir.is_dir() or tokens_dir.is_symlink():
    raise SystemExit(0)

online_names = set()
online_slugs = set()
try:
    if status_path.is_file() and not status_path.is_symlink():
        st_data = json.loads(status_path.read_text(encoding="utf-8"))
        for n in st_data.get("wireguardNodes", []) or []:
            if isinstance(n, dict) and n.get("online"):
                for key in ("name", "givenName"):
                    name = str(n.get(key) or "").lower()
                    if name:
                        online_names.add(name)
                        if name.startswith("oscar-"):
                            online_slugs.add(name[len("oscar-"):])
except Exception:
    pass

academy_meta = {}
try:
    if academy_path.is_file() and not academy_path.is_symlink():
        parsed_ac = json.loads(academy_path.read_text(encoding="utf-8"))
        if isinstance(parsed_ac, dict):
            academy_meta = parsed_ac
except Exception:
    pass
ac_slug = str(academy_meta.get("slug") or "").lower()
ac_node = str(academy_meta.get("nodeName") or "").lower()
ac_exp = int(academy_meta.get("keyExpiresEpoch") or 0) if str(academy_meta.get("keyExpiresEpoch") or "").isdigit() else 0
ac_nodes_by_id = {}
raw_ac_nodes = academy_meta.get("nodes")
if isinstance(raw_ac_nodes, list):
    for item in raw_ac_nodes:
        if isinstance(item, dict):
            nid = str(item.get("id") or item.get("nodeName") or "").strip().lower()
            nname = str(item.get("nodeName") or nid).strip().lower()
            nexp = int(item.get("keyExpiresEpoch") or 0) if str(item.get("keyExpiresEpoch") or "").isdigit() else 0
            if nid:
                ac_nodes_by_id[nid] = (nname, nexp)

now = time.time()
for kfile in tokens_dir.glob("*.key"):
    if kfile.is_symlink() or not kfile.is_file():
        continue
    slug = kfile.stem.lower()
    should_remove = slug in online_slugs
    if not should_remove and ac_slug and slug == ac_slug:
        if ac_node and ac_node in online_names:
            should_remove = True
        elif ac_exp > 0 and now >= ac_exp:
            should_remove = True
    if not should_remove and slug.startswith("academy-node-"):
        nid = slug[len("academy-node-"):]
        if nid in ac_nodes_by_id:
            nname, nexp = ac_nodes_by_id[nid]
            if nname and nname in online_names:
                should_remove = True
            elif nexp > 0 and now >= nexp:
                should_remove = True
        else:
            # Orphaned key for a removed Academy pool node
            should_remove = True
    if not should_remove:
        env_file = sites_dir / f"{slug}.env"
        exp_epoch = 0
        if env_file.is_file() and not env_file.is_symlink():
            for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("KEY_EXPIRES_EPOCH="):
                    raw_exp = line.split("=", 1)[1].strip()
                    if raw_exp.isdigit():
                        exp_epoch = int(raw_exp)
                    break
        try:
            mtime = kfile.stat().st_mtime
        except OSError:
            continue
        if exp_epoch > 0 and now >= exp_epoch:
            should_remove = True
        elif exp_epoch == 0 and (now - mtime) > 604800:
            should_remove = True
    if should_remove:
        try:
            kfile.unlink()
        except OSError:
            pass
PY

    # Atomically claim queued *.request.json files into root-only .staging using
    # O_DIRECTORY|O_NOFOLLOW so symlinks in container-writable queue/jobs are rejected.
    local staged_reqs=()
    local staged_path
    while IFS= read -r staged_path; do
        [[ -n $staged_path ]] && staged_reqs+=("$staged_path")
    done < <(python3 - "$console_dir" "$console_staging_dir" "$console_queue_dir" "$console_jobs_dir" <<'PY'
import os, re, secrets, stat, sys

console_dir, stage_dir, queue_dir, jobs_dir = sys.argv[1:5]
req_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.request\.json\Z")

def open_dir_nofollow(base: str, rel: str) -> int:
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in [p for p in rel.split(os.sep) if p and p != "."]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

try:
    stage_fd = open_dir_nofollow(console_dir, os.path.relpath(stage_dir, console_dir))
except OSError:
    sys.exit(0)

try:
    for src_dir in (queue_dir, jobs_dir):
        try:
            src_fd = open_dir_nofollow(console_dir, os.path.relpath(src_dir, console_dir))
        except OSError:
            continue
        try:
            names = sorted(e.name for e in os.scandir(src_fd) if e.name.endswith(".request.json"))
            for name in names:
                try:
                    lst = os.lstat(name, dir_fd=src_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        os.unlink(name, dir_fd=src_fd)
                        continue
                    if not stat.S_ISREG(lst.st_mode) or not req_re.match(name) or ".." in name:
                        os.unlink(name, dir_fd=src_fd)
                        continue
                    staged_name = f"req-{os.getpid()}-{secrets.token_hex(8)}.json"
                    os.replace(name, staged_name, src_dir_fd=src_fd, dst_dir_fd=stage_fd)
                    print(os.path.join(stage_dir, staged_name))
                except OSError:
                    pass
        finally:
            os.close(src_fd)
finally:
    os.close(stage_fd)
PY
)

    local processing
    if ((${#staged_reqs[@]} > 0)); then
    for processing in "${staged_reqs[@]}"; do
        [[ -f $processing && ! -L $processing ]] || continue

        local job_id action requested_by created_at p_slug p_display p_expire p_trusted p_filename p_pull p_enabled p_reason p_allow_users
        eval "$(python3 - "$processing" <<'PY'
import json, os, shlex, stat, sys
path = sys.argv[1]
d = {}
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_size <= 65536:
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = -1
                parsed = json.load(fh)
                if isinstance(parsed, dict):
                    d = parsed
    finally:
        if fd >= 0:
            os.close(fd)
except Exception:
    d = {}
params = d.get("params") if isinstance(d.get("params"), dict) else {}
vals = {
    "job_id": str(d.get("jobId") or ""),
    "action": str(d.get("action") or ""),
    "requested_by": str(d.get("requestedBy") or "admin"),
    "created_at": str(d.get("createdAt") or ""),
    "p_slug": str(params.get("slug") or ""),
    "p_display": str(params.get("displayName") or ""),
    "p_expire": str(params.get("expireIn") or "24h"),
    "p_trusted": "true" if params.get("withTrustedHeaders", True) else "false",
    "p_filename": str(params.get("filename") or ""),
    "p_pull": "true" if params.get("pullRepo", True) else "false",
    "p_enabled": "true" if params.get("enabled", False) else "false",
    "p_reason": str(params.get("reason") or ""),
    "p_allow_users": str(params.get("allowUsers") or ""),
}
for k, v in vals.items():
    print(f"{k}={shlex.quote(v)}")
PY
)"
        rm -f -- "$processing"
        # Strict jobId validation before creating any log or result file (C-7)
        if ! valid_job_id "$job_id"; then
            printf 'WARNING: Rejected queued request with invalid jobId.\n' >&2
            continue
        fi

        local log_file
        log_file=$(mktemp "$console_staging_dir/.job-$job_id.XXXXXX.log")
        chmod 0600 "$log_file"

        write_job_state() {
            local j_state=$1 j_stage=$2 j_progress=$3 j_msg=$4 j_result_json=${5:-"{}"}
            # Pass j_result_json via fd 3 (never sys.argv) and stage atomically via root-only .staging
            python3 - "$job_id" "$action" "$requested_by" "$created_at" "$j_state" "$j_stage" "$j_progress" "$j_msg" "$log_file" 3<<<"$j_result_json" <<'PY' \
                | safe_atomic_write_console_file "$console_jobs_dir" "$job_id.result.json" 0640 10003 10003
import datetime as dt, json, os, sys

job_id, action, req_by, created_at, st, stage, prog, msg, log_path = sys.argv[1:10]
now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
try:
    with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
        log_txt = lf.read()[-16000:]
except OSError:
    log_txt = ""
try:
    with os.fdopen(3, "r", encoding="utf-8") as rf:
        res_json = rf.read().strip()
    res_obj = json.loads(res_json) if res_json else {}
except Exception:
    res_obj = {}
payload = {
    "jobId": job_id,
    "action": action,
    "state": st,
    "stage": stage,
    "progress": int(prog),
    "message": msg,
    "requestedBy": req_by,
    "createdAt": created_at or now,
    "updatedAt": now,
    "completedAt": now if st in ("completed", "failed", "rolled-back") else "",
    "log": log_txt,
    "result": res_obj,
}
print(json.dumps(payload, indent=2))
PY
        }

        write_job_state "running" "Running $action" 25 "Executing allowlisted Hub operation '$action'..."
        local rc=0 extra_json="{}" hub_domain
        hub_domain=$(read_kv "$config_file" HUB_DOMAIN)

        case $action in
            add-site)
                if ! valid_slug "$p_slug" || ! valid_hs_expiration "$p_expire" || ! valid_display_name "${p_display:-OSCAR Site ($p_slug)}" false; then
                    printf 'Rejected invalid or reserved add-site parameters.\n' >"$log_file"
                    rc=1
                else
                    local hdr_flag="--with-trusted-headers"
                    [[ $p_trusted == false ]] && hdr_flag="--no-trusted-headers"
                    bash "$repo_root/oscar-hub.sh" add-site "$p_slug" \
                        --display-name "${p_display:-OSCAR Site ($p_slug)}" \
                        --expire-in "$p_expire" \
                        "$hdr_flag" >"$log_file" 2>&1 || rc=$?
                    if [[ $rc -eq 0 && -f "$tokens_dir/$p_slug.key" && ! -L "$tokens_dir/$p_slug.key" ]]; then
                        # Read enrollment key directly from 0600 file (never pass secret in sys.argv)
                        extra_json=$(python3 - "$p_slug" "$hub_domain" "$tokens_dir/$p_slug.key" <<'PY'
import json, sys
slug, dom, key_file = sys.argv[1:4]
with open(key_file, "r", encoding="utf-8") as kf:
    key = kf.read().strip()
linux_cmd = (
    f"sudo bash oscar.sh remote-access enable \\\n"
    f"  --domain {dom} \\\n"
    f"  --service {slug} \\\n"
    f"  --auth-key-file /root/{slug}.key\n"
    f"sudo shred -u /root/{slug}.key"
)
win_cmd = (
    f".\\oscar.bat remote-access enable `\n"
    f"  -Domain {dom} `\n"
    f"  -Service {slug} `\n"
    f"  -AuthKeyFile C:\\Users\\Admin\\{slug}.key\n"
    f"Remove-Item -Force C:\\Users\\Admin\\{slug}.key"
)
print(json.dumps({
    "slug": slug,
    "enrollmentKey": key,
    "linuxCommand": linux_cmd,
    "windowsCommand": win_cmd,
}))
PY
)
                        # UI already delivers the enrollment key to the admin modal; remove disk copy immediately (L-11)
                        rm -f -- "$tokens_dir/$p_slug.key"
                    fi
                fi
                ;;
            remove-site)
                if ! valid_slug "$p_slug"; then
                    printf 'Rejected invalid or reserved site slug.\n' >"$log_file"
                    rc=1
                else
                    bash "$repo_root/oscar-hub.sh" remove-site "$p_slug" >"$log_file" 2>&1 || rc=$?
                fi
                ;;
            set-maintenance)
                if ! valid_slug "$p_slug" || [[ ! -f "$sites_dir/$p_slug.env" ]]; then
                    printf 'Rejected invalid or unknown site slug for set-maintenance.\n' >"$log_file"
                    rc=1
                elif [[ $p_enabled == true ]]; then
                    local m_args=(on "$p_slug")
                    [[ -n $p_reason ]] && m_args+=(--reason "$p_reason")
                    [[ -n $p_allow_users ]] && m_args+=(--allow-users "$p_allow_users")
                    bash "$repo_root/oscar-hub.sh" maintenance "${m_args[@]}" >"$log_file" 2>&1 || rc=$?
                else
                    bash "$repo_root/oscar-hub.sh" maintenance off "$p_slug" >"$log_file" 2>&1 || rc=$?
                fi
                ;;
            backup)
                bash "$repo_root/oscar-hub.sh" backup >"$log_file" 2>&1 || rc=$?
                ;;
            restore)
                if [[ ! $p_filename =~ ^oscar-hub-backup-[0-9]{8}T[0-9]{6}Z\.tar\.gz(\.enc)?$ || -L "$backups_dir/$p_filename" || ! -f "$backups_dir/$p_filename" ]]; then
                    printf 'Rejected invalid backup archive filename.\n' >"$log_file"
                    rc=1
                else
                    bash "$repo_root/oscar-hub.sh" restore "$backups_dir/$p_filename" >"$log_file" 2>&1 || rc=$?
                fi
                ;;
            upgrade)
                local pull_args=()
                [[ $p_pull == true ]] && pull_args=(--pull)
                bash "$repo_root/oscar-hub.sh" upgrade "${pull_args[@]}" >"$log_file" 2>&1 || rc=$?
                ;;
            apply-acl)
                bash "$repo_root/oscar-hub.sh" apply-acl >"$log_file" 2>&1 || rc=$?
                ;;
            refresh-status)
                printf 'Refreshed Hub container, WireGuard peer, and host resource telemetry.\n' >"$log_file"
                rc=0
                ;;
            *)
                printf 'Rejected unknown action: %s\n' "$action" >"$log_file"
                rc=1
                ;;
        esac

        if [[ $rc -eq 0 ]]; then
            write_job_state "completed" "Completed" 100 "Hub operation '$action' completed cleanly." "$extra_json"
        elif grep -Fq "automatically rolled back" "$log_file" 2>/dev/null; then
            write_job_state "rolled-back" "Rolled Back Safely" 100 "Upgrade failed health verification and was automatically rolled back to the pre-upgrade backup."
        else
            write_job_state "failed" "Failed" 100 "Hub operation '$action' failed. Expand command output for details."
        fi
        rm -f -- "$log_file"
    done
    fi

    sync_console_runtime_files
    OSCAR_HUB_IN_AGENT=1 publish_host_status
}

cmd_init() {
    local domain="" admin_email="" public_ip="" bind_address="0.0.0.0" dry_run="false"
    while (($# > 0)); do
        case $1 in
            --domain) domain=${2:-}; shift 2 ;;
            --admin-email) admin_email=${2:-}; shift 2 ;;
            --public-ip) public_ip=${2:-}; shift 2 ;;
            --bind-address) bind_address=${2:-}; shift 2 ;;
            --with-authentik) shift ;; # Authentik is always integrated in the Docker Compose ZTNA stack
            --dry-run) dry_run="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for init: $1" ;;
        esac
    done

    domain=$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]')
    [[ -n $domain ]] || fail "--domain <hub.example.org> is required."
    valid_dns_name "$domain" || fail "Invalid DNS domain: $domain"
    [[ -n $admin_email ]] || admin_email="admin@$domain"
    valid_email "$admin_email" || fail "Invalid --admin-email: $admin_email"
    [[ $bind_address =~ ^[0-9A-Fa-f:.]+$ ]] || fail "Invalid --bind-address: $bind_address"

    if [[ -n $public_ip ]]; then
        valid_ipv4 "$public_ip" || fail "Invalid --public-ip IPv4 address: $public_ip"
    elif [[ $dry_run != true ]]; then
        public_ip=$(getent ahostsv4 "vpn.$domain" 2>/dev/null | awk 'NR==1 { print $1 }' || true)
        if [[ -n $public_ip ]] && ! valid_ipv4 "$public_ip"; then
            public_ip=""
        fi
    fi

    load_versions

    mkdir -p "$secrets_dir" "$site_tunnel_secrets_dir" "$academy_secrets_dir" "$tokens_dir" "$rendered_dir" "$sites_dir" "$backups_dir" \
        "$headscale_cfg_dir" "$caddy_sites_dir" "$caddy_site_secrets_dir" "$portal_dir" "$ts_state_dir"
    chmod 0700 "$state_dir" "$secrets_dir" "$site_tunnel_secrets_dir" "$academy_secrets_dir" "$tokens_dir" "$rendered_dir" "$sites_dir" "$ts_state_dir" "$caddy_site_secrets_dir"
    chmod 0755 "$headscale_cfg_dir" "$caddy_dir" "$caddy_sites_dir" "$portal_dir"
    if [[ $(id -u) -eq 0 ]]; then
        chown 10002:10002 "$ts_state_dir"
    fi

    local oidc_client_id="oscar-federation-hub"
    ensure_secret_file "$secrets_dir/oidc-client-secret.txt" 24 >/dev/null
    ensure_secret_file "$secrets_dir/authentik-postgres-password.txt" 24 >/dev/null
    ensure_secret_file "$secrets_dir/authentik-secret-key.txt" 32 >/dev/null
    ensure_secret_file "$secrets_dir/authentik-bootstrap-password.txt" 16 >/dev/null
    ensure_secret_file "$secrets_dir/authentik-api-token.txt" 24 >/dev/null
    ensure_secret_file "$secrets_dir/hub-console-internal-secret.txt" 24 >/dev/null
    ensure_secret_file "$secrets_dir/hub-backup-key.txt" 32 >/dev/null
    if [[ ! -f "$secrets_dir/hub-tailscale-auth-key.txt" ]]; then
        : >"$secrets_dir/hub-tailscale-auth-key.txt"
        chmod 0600 "$secrets_dir/hub-tailscale-auth-key.txt"
    fi
    chmod 0600 "$secrets_dir"/*.txt

    cat >"$config_file" <<EOF
HUB_DOMAIN=$domain
ADMIN_EMAIL=$admin_email
PUBLIC_IPV4=$public_ip
OIDC_CLIENT_ID=$oidc_client_id
CADDY_BIND_ADDRESS=$bind_address
HEADSCALE_STUN_BIND=$bind_address
HUB_FORWARD_AUTH_VALIDITY=hours=8
HUB_WEBAUTHN_USER_VERIFICATION=required
EOF
    chmod 0600 "$config_file"

    local esc_domain derp_ip_line=""
    esc_domain=$(escape_sed_replacement "$domain")
    if [[ -n $public_ip ]]; then
        derp_ip_line="    ipv4: $public_ip"
    fi

    # 1. Render Headscale config & strict Hub-and-Spoke ACL
    awk -v ip_line="$derp_ip_line" '{
        if ($0 == "__DERP_PUBLIC_IP_LINE__") {
            if (length(ip_line) > 0) print ip_line
        } else {
            print $0
        }
    }' "$repo_root/templates/headscale-config.yaml.tmpl" \
        | sed -e "s/__HUB_DOMAIN__/$esc_domain/g" >"$headscale_cfg_dir/config.yaml"
    chmod 0644 "$headscale_cfg_dir/config.yaml"

    cp "$repo_root/templates/headscale-acl.hujson.tmpl" "$headscale_cfg_dir/acl.hujson"
    chmod 0644 "$headscale_cfg_dir/acl.hujson"

    # 2. Render Authentik 2026+ Blueprint (groups, OIDC + role policy, domain forward-auth, Passkeys)
    render_authentik_blueprint

    # 3. Render Caddyfile, registered site routes, Hub Portal & unprivileged Control Center files
    write_compose_env
    sync_academy_router_runtime_files
    render_all_site_caddyfiles
    render_portal_html
    sync_console_runtime_files

    if [[ $dry_run == true ]]; then
        info "[dry-run] Rendered Headscale, Caddy, Authentik Blueprint, Hub Control Center, and Docker Compose environment under $state_dir."
    else
        command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Run: sudo ./oscar-hub.sh install-prereqs"
        info "Building Hub Control Center and starting Headscale, Authentik, and Caddy containers..."
        run_compose up --build --detach --wait headscale authentik-postgres authentik-server authentik-worker hub-console caddy

        info "Initializing Headscale users (oscar-hub, oscar-sites, oscar-academy) and strict Hub-and-Spoke ACL..."
        local hub_uid
        hub_uid=$(ensure_headscale_user_id oscar-hub)
        ensure_headscale_user_id oscar-sites >/dev/null
        ensure_headscale_user_id oscar-academy >/dev/null
        run_compose exec -T headscale headscale policy set -f /etc/headscale/acl.hujson

        if [[ ! -s "$ts_state_dir/node/tailscaled.state" ]]; then
            info "Minting Hub gateway WireGuard enrollment key (tag:oscar-hub-gateway)..."
            local hub_key
            hub_key=$(run_compose exec -T headscale headscale preauthkeys create \
                -u "$hub_uid" --tags tag:oscar-hub-gateway -e 1h -o json \
                | python3 -c "import json, sys; print(json.load(sys.stdin)['key'])")
            printf '%s\n' "$hub_key" >"$secrets_dir/hub-tailscale-auth-key.txt"
            if [[ $(id -u) -eq 0 ]]; then
                chown 10002:10002 "$secrets_dir/hub-tailscale-auth-key.txt"
                chmod 0400 "$secrets_dir/hub-tailscale-auth-key.txt"
            else
                chmod 0644 "$secrets_dir/hub-tailscale-auth-key.txt"
            fi
        fi

        info "Starting unprivileged Hub WireGuard gateway (hub-tailscale)..."
        run_compose up --detach --wait hub-tailscale

        # Configure Authentik System Settings base_url so recovery links & admin UI have zero base-URL warnings
        # Read Authentik API token from 0600 file in Python (never pass secret via sys.argv)
        python3 - "$domain" "$secrets_dir/authentik-api-token.txt" <<'PY' >/dev/null 2>&1 || true
import json, sys, urllib.request
dom, tok_path = sys.argv[1:3]
with open(tok_path, "r", encoding="utf-8") as fh:
    tok = fh.read().strip()
req = urllib.request.Request(
    f"https://auth.{dom}/api/v3/admin/settings/",
    data=json.dumps({"base_url": f"https://auth.{dom}"}).encode("utf-8"),
    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
    method="PATCH",
)
urllib.request.urlopen(req, timeout=10).read()
PY

        if [[ $(id -u) -eq 0 && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
            cmd_install_agent
        else
            publish_host_status
        fi
    fi

    cat <<EOF

========================================================================
OSCAR Federation Hub Initialized ($domain)
========================================================================
Stack            : Headscale $HEADSCALE_VERSION + Tailscale $TAILSCALE_VERSION + Caddy $CADDY_VERSION + Authentik $AUTHENTIK_VERSION
Hub Control UI   : https://$domain/  (Manage Sites, Users/Invites, Updates & Backups in browser!)
Authentik Console: https://auth.$domain/if/admin/
WireGuard Control: https://vpn.$domain
Bootstrap User   : akadmin
Bootstrap Secret : $secrets_dir/authentik-bootstrap-password.txt
Pre-Created Roles: oscar-admins, oscar-operators, oscar-viewers

Next step — register each OSCAR server (via Hub Control UI -> "+ Add OSCAR Site" or CLI):
  sudo ./oscar-hub.sh add-site north-gate --display-name "North Gate Portal"

OSCAR Node "Users & Access -> Sign-In & SSO Policy" Settings:
  Enable Trusted Tunnel Header SSO : ON
  Verified User Header             : X-Authentik-Username
  Verified Groups Header           : X-Authentik-Groups
  Tunnel Shared Secret             : (see Hub UI -> Sites & Tunnels -> Zero-Click SSO Setup Values)
  OIDC Issuer URL (optional)       : https://auth.$domain/application/o/oscar-federation-sso/
  OIDC Client ID                   : $oidc_client_id
  OIDC Client Secret               : (see Hub UI -> Sites & Tunnels -> Zero-Click SSO Setup Values)
  External SSO Admin Console URL   : https://$domain/
========================================================================
EOF
}

cmd_add_site() {
    require_initialized
    load_versions

    local site_slug="" display_name="" with_trusted_headers="true" no_mint_key="false" expire_in="24h" dry_run="false"
    local rotate_tunnel_secret="false" mobile_ingest_opt=""
    if (($# > 0)) && [[ $1 != --* ]]; then
        site_slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        shift
    fi
    while (($# > 0)); do
        case $1 in
            --display-name) display_name=${2:-}; shift 2 ;;
            --with-trusted-headers) with_trusted_headers="true"; shift ;;
            --no-trusted-headers) with_trusted_headers="false"; shift ;;
            --mobile-ingest) mobile_ingest_opt="true"; shift ;;
            --no-mobile-ingest) mobile_ingest_opt="false"; shift ;;
            --rotate-tunnel-secret) rotate_tunnel_secret="true"; shift ;;
            --no-mint-key|--no-mint-token|--no-key) no_mint_key="true"; shift ;;
            --expire-in) expire_in=${2:-}; shift 2 ;;
            --dry-run) dry_run="true"; shift ;;
            *) fail "Unknown option for add-site: $1" ;;
        esac
    done

    [[ -n $site_slug ]] || fail "Site slug is required (e.g. ./oscar-hub.sh add-site north-gate)."
    if is_reserved_slug "$site_slug"; then
        if [[ $site_slug == "academy" ]]; then
            fail "Site slug 'academy' is reserved for Multi-Tenant OSCAR Academy. Use: ./oscar-hub.sh add-academy"
        fi
        fail "Site slug '$site_slug' is reserved and cannot be registered."
    fi
    local active_academy_slug
    active_academy_slug=$(get_configured_academy_slug)
    if [[ -n $active_academy_slug && $site_slug == "$active_academy_slug" ]]; then
        fail "Site slug '$site_slug' is currently in use by OSCAR Academy (remove or change Academy slug first)."
    fi
    valid_slug "$site_slug" || fail "Invalid site slug '$site_slug' (use lowercase letters, digits, and hyphens)."
    valid_hs_expiration "$expire_in" || fail "Invalid --expire-in '$expire_in' (examples: 30m, 24h, 7d)."
    [[ -n $display_name ]] || display_name="OSCAR Site ($site_slug)"
    valid_display_name "$display_name" false || fail "Display name must be <= 100 chars without quotes, control characters, or newlines."

    local hub_domain existing_env="$sites_dir/$site_slug.env"
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    mkdir -p "$site_tunnel_secrets_dir" "$caddy_site_secrets_dir"
    chmod 0700 "$site_tunnel_secrets_dir" "$caddy_site_secrets_dir"

    # Mandatory unique per-site tunnel shared secret (H-16; zero global fallback).
    local per_site_secret_file="$site_tunnel_secrets_dir/$site_slug.txt"
    if [[ $rotate_tunnel_secret == true ]]; then
        rm -f -- "$per_site_secret_file"
    fi
    if [[ $with_trusted_headers == true ]]; then
        ensure_secret_file "$per_site_secret_file" 24 >/dev/null
    fi

    local key_expires_epoch="" prev_maint_mode="" prev_maint_reason="" prev_maint_allow="" prev_maint_updated="" prev_mobile_ingest=""
    if [[ -f $existing_env && ! -L $existing_env ]]; then
        prev_maint_mode=$(read_kv "$existing_env" MAINTENANCE_MODE)
        prev_maint_reason=$(read_kv "$existing_env" MAINTENANCE_REASON)
        prev_maint_allow=$(read_kv "$existing_env" MAINTENANCE_ALLOW_USERS)
        prev_maint_updated=$(read_kv "$existing_env" MAINTENANCE_UPDATED_AT)
        prev_mobile_ingest=$(read_kv "$existing_env" MOBILE_INGEST_ENABLED)
    fi
    local effective_mobile_ingest="${mobile_ingest_opt:-${prev_mobile_ingest:-false}}"
    [[ $effective_mobile_ingest == true ]] || effective_mobile_ingest="false"
    if [[ $no_mint_key != true ]]; then
        local exp_secs
        exp_secs=$(hs_expiration_to_seconds "$expire_in")
        key_expires_epoch=$(( $(date -u +%s) + exp_secs ))
    elif [[ -f $existing_env && ! -L $existing_env ]]; then
        key_expires_epoch=$(read_kv "$existing_env" KEY_EXPIRES_EPOCH)
    fi

    {
        printf 'SITE_SLUG=%s\n' "$site_slug"
        printf 'SITE_DISPLAY_NAME=%s\n' "$display_name"
        printf 'WITH_TRUSTED_HEADERS=%s\n' "$with_trusted_headers"
        printf 'TUNNEL_SECRET_SCOPE=per-site\n'
        printf 'KEY_EXPIRES_EPOCH=%s\n' "$key_expires_epoch"
        printf 'MOBILE_INGEST_ENABLED=%s\n' "$effective_mobile_ingest"
        if [[ $prev_maint_mode == true ]]; then
            printf 'MAINTENANCE_MODE=true\n'
            printf 'MAINTENANCE_REASON=%s\n' "$prev_maint_reason"
            printf 'MAINTENANCE_ALLOW_USERS=%s\n' "$prev_maint_allow"
            printf 'MAINTENANCE_UPDATED_AT=%s\n' "$prev_maint_updated"
        fi
    } >"$existing_env"
    chmod 0600 "$existing_env"

    render_site_caddyfile "$site_slug" "$display_name" "$with_trusted_headers" "${prev_maint_mode:-false}" "$prev_maint_reason" "$prev_maint_allow" "$effective_mobile_ingest"
    render_portal_html
    sync_console_runtime_files
    reload_caddy_if_running "$dry_run"

    local key_file="$tokens_dir/$site_slug.key"
    if [[ $no_mint_key != true ]]; then
        if [[ $dry_run == true ]]; then
            printf 'dry-run-headscale-preauth-key-%s\n' "$site_slug" >"$key_file"
            chmod 0600 "$key_file"
        else
            local sites_uid site_key
            sites_uid=$(ensure_headscale_user_id oscar-sites)
            delete_headscale_nodes_by_hostname "oscar-$site_slug"
            site_key=$(run_compose exec -T headscale headscale preauthkeys create \
                -u "$sites_uid" --tags tag:oscar-site -e "$expire_in" -o json \
                | python3 -c "import json, sys; print(json.load(sys.stdin)['key'])")
            printf '%s\n' "$site_key" >"$key_file"
            chmod 0600 "$key_file"
        fi
    fi

    [[ $dry_run == true ]] || publish_host_status

    cat <<EOF

========================================================================
Site Registered:          https://$site_slug.$hub_domain
Practice Sandbox Tunnel:  https://$site_slug-sandbox.$hub_domain
WireGuard MagicDNS Peer:  oscar-$site_slug.oscar.internal
Tunnel Secret Scope:      per-site
========================================================================
EOF
    if [[ $no_mint_key != true ]]; then
        cat <<EOF
Single-Use Enrollment Key File (valid $expire_in, copy securely & delete after setup):
  $key_file

1) Run on a Linux OSCAR 4.0+ server:
   sudo bash oscar.sh remote-access enable \\
     --domain $hub_domain \\
     --service $site_slug \\
     --auth-key-file /root/$site_slug.key
   sudo shred -u /root/$site_slug.key

2) Or run on a Windows 11 OSCAR 4.0+ server (Administrator PowerShell):
   .\\oscar.bat remote-access enable \`
     -Domain $hub_domain \`
     -Service $site_slug \`
     -AuthKeyFile C:\\Users\\Admin\\$site_slug.key
   Remove-Item -Force C:\\Users\\Admin\\$site_slug.key
EOF
    else
        printf 'Existing WireGuard node preserved without minting a new enrollment key.\n'
    fi
    if [[ $with_trusted_headers == true ]]; then
        cat <<EOF

3) Zero-Click Authentik Forward-Auth SSO (OSCAR -> Users & Access -> Sign-In & SSO Policy):
   Enable Trusted Tunnel Header SSO : ON
   Verified User Header             : X-Authentik-Username
   Verified Groups Header           : X-Authentik-Groups
   Tunnel Shared Secret             : (see Hub UI or $per_site_secret_file)
   External SSO Admin Console URL   : https://$hub_domain/
========================================================================
EOF
    fi
}

cmd_remove_site() {
    require_initialized
    load_versions

    local site_slug="" dry_run="false"
    if (($# > 0)) && [[ $1 != --* ]]; then
        site_slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        shift
    fi
    while (($# > 0)); do
        case $1 in
            --dry-run) dry_run="true"; shift ;;
            *) fail "Unknown option for remove-site: $1" ;;
        esac
    done
    [[ -n $site_slug ]] || fail "Site slug is required."
    if is_reserved_slug "$site_slug"; then
        fail "Site slug '$site_slug' is reserved and cannot be removed."
    fi
    valid_slug "$site_slug" || fail "Invalid site slug: $site_slug"

    if [[ $dry_run == true ]]; then
        info "[dry-run] Would delete Headscale node oscar-$site_slug and remove Caddy routes."
    else
        delete_headscale_nodes_by_hostname "oscar-$site_slug"
    fi

    rm -f -- \
        "$sites_dir/$site_slug.env" \
        "$caddy_sites_dir/$site_slug.caddy" \
        "$caddy_site_secrets_dir/$site_slug.caddy" \
        "$site_tunnel_secrets_dir/$site_slug.txt" \
        "$tokens_dir/$site_slug.key"
    render_portal_html
    sync_console_runtime_files
    reload_caddy_if_running "$dry_run"
    [[ $dry_run == true ]] || publish_host_status
    info "Removed site '$site_slug'."
}

cmd_add_academy() {
    require_initialized
    load_versions

    local academy_slug="academy" display_name="OSCAR Academy" node_name="oscar-academy"
    local local_upstream="" expire_in="24h" dry_run="false" quiet="false"
    local rotate_secret="false" no_mint_key="false"
    while (($# > 0)); do
        case $1 in
            --slug) academy_slug=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --display-name) display_name=${2:-}; shift 2 ;;
            --node-name) node_name=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --local-upstream) local_upstream=${2:-}; shift 2 ;;
            --expire-in) expire_in=${2:-}; shift 2 ;;
            --rotate-secret) rotate_secret="true"; shift ;;
            --no-mint-key|--no-mint-token|--no-key) no_mint_key="true"; shift ;;
            --quiet|-q) quiet="true"; shift ;;
            --dry-run) dry_run="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for add-academy: $1" ;;
        esac
    done

    [[ -n $academy_slug ]] || fail "Academy slug cannot be empty."
    if ! valid_academy_slug "$academy_slug"; then
        fail "Invalid or reserved Academy slug '$academy_slug' (use lowercase letters, digits, and hyphens; Hub control-plane slugs are reserved)."
    fi
    if [[ -f "$sites_dir/$academy_slug.env" ]]; then
        fail "Slug '$academy_slug' is already registered as an operational OSCAR site."
    fi
    valid_display_name "$display_name" false || fail "Display name must be <= 100 chars without quotes, control characters, or newlines."
    valid_hs_expiration "$expire_in" || fail "Invalid --expire-in '$expire_in' (examples: 30m, 24h, 7d)."

    local mode="tunnel"
    if [[ -n $local_upstream ]]; then
        mode="local-upstream"
        if ! valid_local_upstream "$local_upstream"; then
            fail "Invalid or disallowed --local-upstream '$local_upstream' (expected <host:port>; Hub internal services and Caddy admin :2019 are forbidden)."
        fi
        node_name=""
    else
        if ! valid_academy_node_name "$node_name"; then
            fail "Invalid --node-name '$node_name' (use lowercase letters, digits, and hyphens; oscar-hub-gateway is forbidden)."
        fi
        local sf sslug
        for sf in "$sites_dir"/*.env; do
            [[ -f $sf && ! -L $sf ]] || continue
            sslug=$(read_kv "$sf" SITE_SLUG)
            if [[ -n $sslug && "oscar-$sslug" == "$node_name" ]]; then
                fail "Academy --node-name '$node_name' collides with operational site '$sslug'."
            fi
        done
    fi

    local hub_domain prev_slug="" prev_node="" prev_mode=""
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    mkdir -p "$academy_secrets_dir" "$caddy_site_secrets_dir" "$caddy_sites_dir" "$tokens_dir"
    chmod 0700 "$academy_secrets_dir" "$caddy_site_secrets_dir" "$tokens_dir"

    if [[ -L $academy_file ]]; then
        fail "Refusing to operate on symlink Academy metadata file: $academy_file"
    fi

    local prev_meta_lines=""
    if [[ -f $academy_file ]]; then
        prev_meta_lines=$(python3 - "$academy_file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
    if isinstance(d, dict):
        print(str(d.get("slug") or "").strip().lower())
        print(str(d.get("nodeName") or "").strip().lower())
        print(str(d.get("mode") or "").strip().lower())
except Exception:
    pass
PY
)
        prev_slug=$(printf '%s\n' "$prev_meta_lines" | sed -n '1p')
        prev_node=$(printf '%s\n' "$prev_meta_lines" | sed -n '2p')
        prev_mode=$(printf '%s\n' "$prev_meta_lines" | sed -n '3p')
    fi

    # Clean up prior Academy route/secret files if slug changed
    if [[ -n $prev_slug && $prev_slug != "$academy_slug" ]] && valid_academy_slug "$prev_slug"; then
        rm -f -- \
            "$caddy_sites_dir/$prev_slug.caddy" \
            "$caddy_site_secrets_dir/$prev_slug.caddy" \
            "$caddy_site_secrets_dir/$prev_slug-router.caddy" \
            "$academy_secrets_dir/$prev_slug.txt" \
            "$tokens_dir/$prev_slug.key"
    fi
    if [[ $prev_mode == "tunnel" && -n $prev_node && $prev_node != "$node_name" && $dry_run != true ]]; then
        delete_headscale_academy_nodes_by_hostname "$prev_node"
    fi

    local academy_secret_name="$academy_slug.txt"
    if [[ -f $academy_file && $prev_slug == "$academy_slug" ]]; then
        academy_secret_name=$(python3 - "$academy_file" "$academy_slug" <<'PY'
import json, re, sys
sec_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.txt\Z")
meta_path, slug = sys.argv[1:3]
sec_name = f"{slug}.txt"
try:
    with open(meta_path, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    nodes = d.get("nodes")
    if isinstance(nodes, list) and nodes and isinstance(nodes[0], dict):
        cand = str(nodes[0].get("secretFile") or "").strip()
        if sec_re.match(cand) and ".." not in cand:
            sec_name = cand
except Exception:
    pass
print(sec_name)
PY
)
    fi

    local academy_secret_file="$academy_secrets_dir/$academy_secret_name"
    if [[ $rotate_secret == true ]]; then
        rm -f -- "$academy_secret_file"
    fi
    ensure_secret_file "$academy_secret_file" 32 >/dev/null

    local key_expires_epoch=""
    if [[ $mode == "tunnel" && $no_mint_key != true ]]; then
        local exp_secs
        exp_secs=$(hs_expiration_to_seconds "$expire_in")
        key_expires_epoch=$(( $(date -u +%s) + exp_secs ))
    fi

    # Persist Academy metadata atomically (0600), preserving any existing maintenance fields
    # and any additional multi-node pool members in nodes[1:] (v2 schema).
    python3 - \
        "$academy_file" \
        "$academy_slug" \
        "$display_name" \
        "$mode" \
        "$node_name" \
        "$local_upstream" \
        "$hub_domain" \
        "$key_expires_epoch" \
        "$academy_secret_name" <<'PY'
import datetime as dt
import json
import os
import sys

meta_path, slug, display_name, mode, node_name, local_upstream, domain, exp_str, sec_name = sys.argv[1:10]
prev = {}
if os.path.isfile(meta_path) and not os.path.islink(meta_path):
    try:
        with open(meta_path, "r", encoding="utf-8") as fh:
            parsed = json.load(fh)
        if isinstance(parsed, dict):
            prev = parsed
    except Exception:
        prev = {}

key_exp = int(exp_str) if exp_str.isdigit() else int(prev.get("keyExpiresEpoch") or 0)
if mode != "tunnel":
    key_exp = 0

node0_id = node_name if (mode == "tunnel" and node_name) else slug
existing_nodes = prev.get("nodes") if isinstance(prev.get("nodes"), list) else []
preserved_tail = [n for n in existing_nodes[1:] if isinstance(n, dict)]

for other in preserved_tail:
    oid = str(other.get("id") or "").strip().lower()
    oname = str(other.get("nodeName") or "").strip().lower()
    oup = str(other.get("localUpstream") or "").strip()
    if oid == node0_id or (mode == "tunnel" and node_name and oname == node_name) or (mode == "local-upstream" and local_upstream and oup == local_upstream):
        sys.exit(f"Primary node '{node0_id}' collides with existing pool node '{oid}'.")

node0 = {
    "id": node0_id,
    "displayName": display_name,
    "mode": mode,
    "nodeName": node_name if mode == "tunnel" else "",
    "localUpstream": local_upstream if mode == "local-upstream" else "",
    "secretFile": sec_name,
    "keyExpiresEpoch": key_exp,
}
nodes = [node0] + preserved_tail

payload = {
    "version": 2,
    "enabled": True,
    "slug": slug,
    "displayName": display_name,
    "mode": mode,
    "nodeName": node_name if mode == "tunnel" else "",
    "localUpstream": local_upstream if mode == "local-upstream" else "",
    "hostname": f"{slug}.{domain}",
    "url": f"https://{slug}.{domain}/",
    "keyExpiresEpoch": key_exp,
    "nodes": nodes,
    "maintenanceMode": bool(prev.get("maintenanceMode", False)),
    "maintenanceReason": str(prev.get("maintenanceReason") or ""),
    "maintenanceAllowUsers": prev.get("maintenanceAllowUsers") if isinstance(prev.get("maintenanceAllowUsers"), list) else [],
    "maintenanceUpdatedAt": str(prev.get("maintenanceUpdatedAt") or ""),
    "updatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

tmp = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(json.dumps(payload, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, meta_path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY

    # Ensure Headscale ACL includes tag:oscar-academy on upgraded Hubs
    if [[ ! -f "$headscale_cfg_dir/acl.hujson" ]] || ! grep -Fq '"tag:oscar-academy"' "$headscale_cfg_dir/acl.hujson" 2>/dev/null; then
        cp "$repo_root/templates/headscale-acl.hujson.tmpl" "$headscale_cfg_dir/acl.hujson"
        chmod 0644 "$headscale_cfg_dir/acl.hujson"
    fi

    write_compose_env
    sync_academy_router_runtime_files
    render_authentik_blueprint
    render_all_site_caddyfiles
    render_portal_html
    sync_console_runtime_files
    if [[ $dry_run != true ]] && (( $(get_academy_node_count) >= 2 )) && command -v docker >/dev/null 2>&1; then
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq academy-router; then
            run_compose kill -s HUP academy-router >/dev/null 2>&1 || true
        else
            run_compose up --build --detach --wait academy-router >/dev/null
        fi
    fi
    if [[ $quiet == true ]]; then
        reload_caddy_if_running "$dry_run" >/dev/null
    else
        reload_caddy_if_running "$dry_run"
    fi

    local key_file="$tokens_dir/$academy_slug.key"
    if [[ $mode == "tunnel" && $no_mint_key != true ]]; then
        if [[ $dry_run == true ]]; then
            printf 'dry-run-headscale-academy-preauth-key-%s\n' "$academy_slug" >"$key_file"
            chmod 0600 "$key_file"
        else
            local academy_uid academy_key
            academy_uid=$(ensure_headscale_user_id oscar-academy)
            run_compose exec -T headscale headscale policy set -f /etc/headscale/acl.hujson >/dev/null
            delete_headscale_academy_nodes_by_hostname "$node_name"
            academy_key=$(run_compose exec -T headscale headscale preauthkeys create \
                -u "$academy_uid" --tags tag:oscar-academy -e "$expire_in" -o json \
                | python3 -c "import json, sys; print(json.load(sys.stdin)['key'])")
            printf '%s\n' "$academy_key" >"$key_file"
            chmod 0600 "$key_file"
        fi
    elif [[ $mode == "local-upstream" ]]; then
        rm -f -- "$key_file"
    fi

    if [[ $dry_run != true ]]; then
        publish_host_status
    fi

    if [[ $quiet == true ]]; then
        return 0
    fi

    local svc_suffix="$node_name"
    [[ $svc_suffix == oscar-* ]] && svc_suffix="${svc_suffix#oscar-}"

    cat <<EOF

========================================================================
OSCAR Academy Registered: https://$academy_slug.$hub_domain/
Display Name:             $display_name
Upstream Mode:            $mode
EOF
    if [[ $mode == "tunnel" ]]; then
        cat <<EOF
WireGuard MagicDNS Peer:  $node_name.oscar.internal:18445
Headscale ACL Tag:        tag:oscar-academy (strict hub-gateway -> :18445 only)
Academy Secret File:      $academy_secret_file (0600, 32-byte hex)
========================================================================
EOF
        if [[ $no_mint_key != true ]]; then
            cat <<EOF
Single-Use Enrollment Key File (valid $expire_in, copy securely & delete after setup):
  $key_file

1) Copy $key_file and $academy_secret_file securely to the Academy host, then run:
   sudo bash oscar.sh academy init --mode hub --hub-secret-file /root/$academy_slug-secret.txt
   sudo bash oscar.sh academy enable-tunnel \\
     --domain $hub_domain \\
     --service $svc_suffix \\
     --auth-key-file /root/$academy_slug.key
   sudo shred -u /root/$academy_slug.key /root/$academy_slug-secret.txt

2) Verify Academy route & tunnel health on the Hub:
   sudo ./oscar-hub.sh academy-status
========================================================================
EOF
        else
            printf 'Existing Academy WireGuard registration preserved without minting a new enrollment key.\n'
        fi
    else
        cat <<EOF
Local Upstream Target:    http://$local_upstream
Academy Secret File:      $academy_secret_file (0600, 32-byte hex)
========================================================================
Configure your co-located/LAN OSCAR Academy host with:
  sudo bash oscar.sh academy init --mode hub --hub-secret-file $academy_secret_file
and trust Hub-verified identity headers (X-Authentik-Username / X-Authentik-Groups).
========================================================================
EOF
    fi
}

cmd_academy_node_add() {
    require_initialized
    load_versions

    local node_name="" display_name="" local_upstream="" expire_in="24h"
    local dry_run="false" json_out="false" no_mint_key="false"
    while (($# > 0)); do
        case $1 in
            --node-name) node_name=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --display-name) display_name=${2:-}; shift 2 ;;
            --local-upstream) local_upstream=${2:-}; shift 2 ;;
            --expire-in) expire_in=${2:-}; shift 2 ;;
            --no-mint-key|--no-mint-token|--no-key) no_mint_key="true"; shift ;;
            --json) json_out="true"; shift ;;
            --dry-run) dry_run="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for academy-node-add: $1" ;;
        esac
    done

    [[ -f $academy_file && ! -L $academy_file ]] || fail "OSCAR Academy is not enabled yet. Run: sudo ./oscar-hub.sh add-academy first."
    local ac_slug
    ac_slug=$(get_configured_academy_slug)
    [[ -n $ac_slug ]] || fail "OSCAR Academy is not enabled yet. Run: sudo ./oscar-hub.sh add-academy first."

    [[ -n $node_name ]] || fail "--node-name <hostname> is required (e.g. ./oscar-hub.sh academy-node-add --node-name oscar-academy-2)."
    valid_academy_node_name "$node_name" || fail "Invalid or reserved --node-name '$node_name' (use lowercase letters, digits, and hyphens; oscar-hub-gateway and academy-router are forbidden)."
    valid_hs_expiration "$expire_in" || fail "Invalid --expire-in '$expire_in' (examples: 30m, 24h, 7d)."
    [[ -n $display_name ]] || display_name="$node_name"
    valid_display_name "$display_name" false || fail "Display name must be <= 100 chars without quotes, control characters, or newlines."

    local mode="tunnel"
    if [[ -n $local_upstream ]]; then
        mode="local-upstream"
        if ! valid_local_upstream "$local_upstream"; then
            fail "Invalid or disallowed --local-upstream '$local_upstream' (expected <host:port>; Hub internal services and Caddy admin :2019 are forbidden)."
        fi
    else
        local sf sslug
        for sf in "$sites_dir"/*.env; do
            [[ -f $sf && ! -L $sf ]] || continue
            sslug=$(read_kv "$sf" SITE_SLUG)
            if [[ -n $sslug && "oscar-$sslug" == "$node_name" ]]; then
                fail "Academy --node-name '$node_name' collides with operational site '$sslug'."
            fi
        done
    fi

    local hub_domain
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    mkdir -p "$academy_secrets_dir" "$caddy_site_secrets_dir" "$caddy_sites_dir" "$tokens_dir"
    chmod 0700 "$academy_secrets_dir" "$caddy_site_secrets_dir" "$tokens_dir"

    local node_sec_name="node-$node_name.txt"
    local node_sec_file="$academy_secrets_dir/$node_sec_name"
    local key_expires_epoch=0
    if [[ $mode == "tunnel" && $no_mint_key != true ]]; then
        local exp_secs
        exp_secs=$(hs_expiration_to_seconds "$expire_in")
        key_expires_epoch=$(( $(date -u +%s) + exp_secs ))
    fi

    # Validate non-duplicate and append node atomically (normalizing v1 -> v2 if needed)
    local total_nodes
    total_nodes=$(python3 - \
        "$academy_file" \
        "$node_name" \
        "$display_name" \
        "$mode" \
        "$local_upstream" \
        "$node_sec_name" \
        "$key_expires_epoch" <<'PY'
import datetime as dt, json, os, sys

meta_path, node_id, display_name, mode, local_upstream, sec_name, exp_str = sys.argv[1:8]
with open(meta_path, "r", encoding="utf-8") as fh:
    meta = json.load(fh)
if not isinstance(meta, dict) or not meta.get("enabled"):
    sys.exit("OSCAR Academy is not enabled.")

slug = str(meta.get("slug") or "academy").strip().lower()
raw_nodes = meta.get("nodes")
if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
    nodes = [dict(n) for n in raw_nodes if isinstance(n, dict)]
else:
    m0 = str(meta.get("mode") or "tunnel").strip().lower()
    if m0 not in ("tunnel", "local-upstream"):
        m0 = "tunnel"
    n0_name = str(meta.get("nodeName") or "oscar-academy").strip().lower() if m0 == "tunnel" else ""
    n0_id = n0_name if n0_name else slug
    nodes = [{
        "id": n0_id,
        "displayName": str(meta.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy",
        "mode": m0,
        "nodeName": n0_name,
        "localUpstream": str(meta.get("localUpstream") or "").strip() if m0 == "local-upstream" else "",
        "secretFile": f"{slug}.txt",
        "keyExpiresEpoch": int(meta.get("keyExpiresEpoch") or 0),
    }]

for existing in nodes:
    eid = str(existing.get("id") or "").strip().lower()
    ename = str(existing.get("nodeName") or "").strip().lower()
    eup = str(existing.get("localUpstream") or "").strip()
    if eid == node_id:
        sys.exit(f"Academy pool node '{node_id}' already exists.")
    if mode == "tunnel" and ename == node_id:
        sys.exit(f"Academy WireGuard node '{node_id}' is already registered in the pool.")
    if mode == "local-upstream" and eup and eup == local_upstream:
        sys.exit(f"Academy local upstream '{local_upstream}' is already registered in the pool.")

new_node = {
    "id": node_id,
    "displayName": display_name,
    "mode": mode,
    "nodeName": node_id if mode == "tunnel" else "",
    "localUpstream": local_upstream if mode == "local-upstream" else "",
    "secretFile": sec_name,
    "keyExpiresEpoch": int(exp_str) if exp_str.isdigit() else 0,
}
nodes.append(new_node)

n0 = nodes[0]
meta["version"] = 2
meta["nodes"] = nodes
meta["mode"] = n0["mode"]
meta["nodeName"] = n0.get("nodeName", "")
meta["localUpstream"] = n0.get("localUpstream", "")
meta["updatedAt"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

tmp = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(json.dumps(meta, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, meta_path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print(len(nodes))
PY
) || fail "Failed to add Academy pool node '$node_name'."

    ensure_secret_file "$node_sec_file" 32 >/dev/null

    if [[ ! -f "$headscale_cfg_dir/acl.hujson" ]] || ! grep -Fq '"tag:oscar-academy"' "$headscale_cfg_dir/acl.hujson" 2>/dev/null; then
        cp "$repo_root/templates/headscale-acl.hujson.tmpl" "$headscale_cfg_dir/acl.hujson"
        chmod 0644 "$headscale_cfg_dir/acl.hujson"
    fi

    write_compose_env
    sync_academy_router_runtime_files
    render_academy_caddyfile
    render_portal_html
    sync_console_runtime_files

    local key_file="$tokens_dir/academy-node-$node_name.key"
    if [[ $mode == "tunnel" && $no_mint_key != true ]]; then
        if [[ $dry_run == true ]]; then
            printf 'dry-run-headscale-academy-node-preauth-key-%s\n' "$node_name" >"$key_file"
            chmod 0600 "$key_file"
        else
            local academy_uid academy_key
            academy_uid=$(ensure_headscale_user_id oscar-academy)
            run_compose exec -T headscale headscale policy set -f /etc/headscale/acl.hujson >/dev/null
            delete_headscale_academy_nodes_by_hostname "$node_name"
            academy_key=$(run_compose exec -T headscale headscale preauthkeys create \
                -u "$academy_uid" --tags tag:oscar-academy -e "$expire_in" -o json \
                | python3 -c "import json, sys; print(json.load(sys.stdin)['key'])")
            printf '%s\n' "$academy_key" >"$key_file"
            chmod 0600 "$key_file"
        fi
    else
        key_file=""
    fi

    if [[ $dry_run != true ]] && command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq academy-router; then
            run_compose kill -s HUP academy-router >/dev/null 2>&1 || true
        elif run_compose ps --status running --services 2>/dev/null | grep -Fxq caddy; then
            run_compose up --build --detach --wait academy-router >&2
        fi
    fi

    if [[ $json_out == true ]]; then
        reload_caddy_if_running "$dry_run" >/dev/null
    else
        reload_caddy_if_running "$dry_run"
    fi

    if [[ $dry_run != true ]]; then
        publish_host_status
    fi

    local svc_suffix="$node_name"
    [[ $svc_suffix == oscar-* ]] && svc_suffix="${svc_suffix#oscar-}"

    if [[ $json_out == true ]]; then
        python3 - "$ac_slug" "$hub_domain" "$node_name" "$display_name" "$mode" "$local_upstream" "$node_sec_file" "$key_file" "$svc_suffix" "$total_nodes" <<'PY'
import json, sys
slug, dom, nid, dname, mode, lup, sec_file, key_file, suffix, total = sys.argv[1:11]
print(json.dumps({
    "added": True,
    "slug": slug,
    "url": f"https://{slug}.{dom}/",
    "id": nid,
    "displayName": dname,
    "mode": mode,
    "nodeName": nid if mode == "tunnel" else "",
    "localUpstream": lup if mode == "local-upstream" else "",
    "secretFile": sec_file,
    "enrollmentKeyFile": key_file,
    "serviceSuffix": suffix,
    "totalNodes": int(total),
    "pooled": int(total) >= 2,
}, indent=2))
PY
        return 0
    fi

    cat <<EOF

========================================================================
Added OSCAR Academy Pool Node: $node_name ($display_name)
Academy Portal:                https://$ac_slug.$hub_domain/
Pool Size:                     $total_nodes node(s) (academy-router active)
Upstream Mode:                 $mode
Node Secret File:              $node_sec_file (0600, 32-byte hex)
EOF
    if [[ $mode == "tunnel" ]]; then
        cat <<EOF
WireGuard MagicDNS Peer:       $node_name.oscar.internal:18445
Headscale ACL Tag:             tag:oscar-academy (strict hub-gateway -> :18445 only)
========================================================================
EOF
        if [[ -n $key_file ]]; then
            cat <<EOF
Single-Use Enrollment Key File (valid $expire_in, copy securely & delete after setup):
  $key_file

1) Copy $node_sec_file and $key_file securely to the new Academy host, then run:
   sudo bash oscar.sh academy init --mode hub --hub-secret-file /root/$node_sec_name
   sudo bash oscar.sh academy enable-tunnel \\
     --domain $hub_domain \\
     --service $svc_suffix \\
     --auth-key-file /root/academy-node-$node_name.key
   sudo shred -u /root/academy-node-$node_name.key /root/$node_sec_name

2) Verify pool health on the Hub:
   sudo ./oscar-hub.sh academy-list
========================================================================
EOF
        fi
    else
        cat <<EOF
Local Upstream Target:         http://$local_upstream
========================================================================
Configure your co-located/LAN OSCAR Academy host with:
  sudo bash oscar.sh academy init --mode hub --hub-secret-file $node_sec_file

Verify pool health on the Hub:
  sudo ./oscar-hub.sh academy-list
========================================================================
EOF
    fi
}

cmd_academy_node_remove() {
    require_initialized
    load_versions

    local target_node="" dry_run="false"
    if (($# > 0)) && [[ $1 != --* ]]; then
        target_node=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        shift
    fi
    while (($# > 0)); do
        case $1 in
            --node-name) target_node=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --yes|-y) shift ;;
            --dry-run) dry_run="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for academy-node-remove: $1" ;;
        esac
    done

    [[ -f $academy_file && ! -L $academy_file ]] || fail "OSCAR Academy is not enabled."
    [[ -n $target_node ]] || fail "Node name is required (e.g. ./oscar-hub.sh academy-node-remove oscar-academy-2)."
    valid_academy_node_name "$target_node" || fail "Invalid Academy node name '$target_node'."

    local removed_info
    removed_info=$(python3 - "$academy_file" "$target_node" <<'PY'
import datetime as dt, json, os, sys

meta_path, target = sys.argv[1:3]
with open(meta_path, "r", encoding="utf-8") as fh:
    meta = json.load(fh)
if not isinstance(meta, dict) or not meta.get("enabled"):
    sys.exit("OSCAR Academy is not enabled.")

slug = str(meta.get("slug") or "academy").strip().lower()
raw_nodes = meta.get("nodes")
if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
    nodes = [dict(n) for n in raw_nodes if isinstance(n, dict)]
else:
    m0 = str(meta.get("mode") or "tunnel").strip().lower()
    n0_name = str(meta.get("nodeName") or "oscar-academy").strip().lower() if m0 == "tunnel" else ""
    nodes = [{
        "id": n0_name if n0_name else slug,
        "displayName": str(meta.get("displayName") or "OSCAR Academy").strip(),
        "mode": m0,
        "nodeName": n0_name,
        "localUpstream": str(meta.get("localUpstream") or "").strip() if m0 == "local-upstream" else "",
        "secretFile": f"{slug}.txt",
        "keyExpiresEpoch": int(meta.get("keyExpiresEpoch") or 0),
    }]

idx_to_remove = -1
for i, n in enumerate(nodes):
    nid = str(n.get("id") or "").strip().lower()
    nname = str(n.get("nodeName") or "").strip().lower()
    if nid == target or (nname and nname == target):
        idx_to_remove = i
        break

if idx_to_remove < 0:
    sys.exit(f"Academy pool node '{target}' not found.")
if len(nodes) <= 1:
    sys.exit(f"Cannot remove the last remaining Academy node '{target}'. Run: sudo ./oscar-hub.sh remove-academy")

removed = nodes.pop(idx_to_remove)
n0 = nodes[0]
meta["version"] = 2
meta["nodes"] = nodes
meta["mode"] = str(n0.get("mode") or "tunnel")
meta["nodeName"] = str(n0.get("nodeName") or "")
meta["localUpstream"] = str(n0.get("localUpstream") or "")
meta["keyExpiresEpoch"] = int(n0.get("keyExpiresEpoch") or 0)
meta["updatedAt"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

tmp = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(json.dumps(meta, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, meta_path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise

print(str(removed.get("id") or target))
print(str(removed.get("mode") or "tunnel"))
print(str(removed.get("nodeName") or ""))
print(str(removed.get("secretFile") or ""))
print(str(len(nodes)))
PY
) || fail "Failed to remove Academy pool node '$target_node'."

    local rem_id rem_mode rem_node rem_sec remaining_count
    rem_id=$(printf '%s\n' "$removed_info" | sed -n '1p')
    rem_mode=$(printf '%s\n' "$removed_info" | sed -n '2p')
    rem_node=$(printf '%s\n' "$removed_info" | sed -n '3p')
    rem_sec=$(printf '%s\n' "$removed_info" | sed -n '4p')
    remaining_count=$(printf '%s\n' "$removed_info" | sed -n '5p')

    if [[ $rem_mode == "tunnel" && -n $rem_node ]]; then
        if [[ $dry_run == true ]]; then
            info "[dry-run] Would delete Headscale Academy node $rem_node (tag:oscar-academy)."
        else
            delete_headscale_academy_nodes_by_hostname "$rem_node"
        fi
    fi

    if [[ -n $rem_sec && $rem_sec != */* && $rem_sec != *..* ]]; then
        rm -f -- "$academy_secrets_dir/$rem_sec"
    fi
    rm -f -- "$tokens_dir/academy-node-$rem_id.key"
    local ac_slug_cur
    ac_slug_cur=$(get_configured_academy_slug)
    if [[ -n $ac_slug_cur && $rem_sec == "$ac_slug_cur.txt" ]]; then
        rm -f -- "$tokens_dir/$ac_slug_cur.key"
    fi

    write_compose_env
    sync_academy_router_runtime_files
    render_academy_caddyfile
    render_portal_html
    sync_console_runtime_files
    reload_caddy_if_running "$dry_run"

    if [[ $dry_run != true ]] && command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        if (( remaining_count < 2 )); then
            run_compose --profile academy-pool stop academy-router >/dev/null 2>&1 || true
            run_compose --profile academy-pool rm -f academy-router >/dev/null 2>&1 || true
        elif run_compose ps --status running --services 2>/dev/null | grep -Fxq academy-router; then
            run_compose kill -s HUP academy-router >/dev/null 2>&1 || true
        fi
        publish_host_status
    fi

    info "Removed OSCAR Academy pool node '$rem_id' ($remaining_count node(s) remaining)."
}

cmd_academy_list() {
    require_initialized
    load_versions

    local json_out="false"
    while (($# > 0)); do
        case $1 in
            --json) json_out="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for academy-list: $1" ;;
        esac
    done

    local nodes_raw="[]"
    if [[ -f $academy_file && ! -L $academy_file ]]; then
        if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
            if run_compose ps --status running --services 2>/dev/null | grep -Fxq headscale; then
                nodes_raw=$(run_compose exec -T headscale headscale nodes list -o json 2>/dev/null || printf '[]')
            fi
        fi
    fi

    python3 - "$academy_file" "$console_data_dir/status.json" "$nodes_raw" "$json_out" <<'PY'
import datetime as dt, json, pathlib, sys

meta_path, status_path, nodes_raw, json_flag = sys.argv[1:5]
as_json = json_flag == "true"
meta_p = pathlib.Path(meta_path)
if not meta_p.is_file() or meta_p.is_symlink():
    if as_json:
        print(json.dumps({"enabled": False, "nodes": []}, indent=2))
    else:
        print("OSCAR Academy is disabled (no nodes configured).")
    sys.exit(0)

try:
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
except Exception:
    meta = {}
if not isinstance(meta, dict) or not meta.get("enabled"):
    if as_json:
        print(json.dumps({"enabled": False, "nodes": []}, indent=2))
    else:
        print("OSCAR Academy is disabled (no nodes configured).")
    sys.exit(0)

slug = str(meta.get("slug") or "academy").strip().lower()
raw_nodes = meta.get("nodes")
if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
    cfg_nodes = [n for n in raw_nodes if isinstance(n, dict)]
else:
    m0 = str(meta.get("mode") or "tunnel").strip().lower()
    n0 = str(meta.get("nodeName") or "oscar-academy").strip().lower() if m0 == "tunnel" else ""
    cfg_nodes = [{
        "id": n0 if n0 else slug,
        "displayName": str(meta.get("displayName") or "OSCAR Academy"),
        "mode": m0,
        "nodeName": n0,
        "localUpstream": str(meta.get("localUpstream") or "") if m0 == "local-upstream" else "",
        "secretFile": f"{slug}.txt",
    }]

wg_nodes = []
try:
    parsed_live = json.loads(nodes_raw.strip() or "[]")
    if isinstance(parsed_live, list) and parsed_live:
        wg_nodes = parsed_live
except Exception:
    pass

live_by_id = {}
st_p = pathlib.Path(status_path)
if st_p.is_file() and not st_p.is_symlink():
    try:
        st_data = json.loads(st_p.read_text(encoding="utf-8"))
        if not wg_nodes and isinstance(st_data.get("wireguardNodes"), list):
            wg_nodes = st_data["wireguardNodes"]
        ac_live = st_data.get("academyLive")
        if isinstance(ac_live, dict) and isinstance(ac_live.get("nodes"), list):
            for ln in ac_live["nodes"]:
                if isinstance(ln, dict) and ln.get("id"):
                    live_by_id[str(ln["id"]).lower()] = ln
    except Exception:
        pass

wg_map = {}
for n in wg_nodes:
    if not isinstance(n, dict):
        continue
    for k in ("name", "given_name", "givenName"):
        v = str(n.get(k) or "").strip().lower()
        if v:
            wg_map[v] = n

items = []
for n in cfg_nodes:
    nid = str(n.get("id") or n.get("nodeName") or slug).strip().lower()
    mode = str(n.get("mode") or "tunnel").strip().lower()
    nname = str(n.get("nodeName") or nid).strip().lower() if mode == "tunnel" else ""
    lup = str(n.get("localUpstream") or "").strip() if mode == "local-upstream" else ""
    online = mode == "local-upstream"
    wg_ip = ""
    last_seen = ""
    if mode == "tunnel" and nname in wg_map:
        peer = wg_map[nname]
        online = bool(peer.get("online", False))
        ips = peer.get("ip_addresses") or peer.get("ipAddresses") or []
        if isinstance(ips, list):
            wg_ip = next((str(ip) for ip in ips if "." in str(ip)), "")
        if not wg_ip:
            wg_ip = str(peer.get("ipv4") or "")
        ls = peer.get("last_seen") or peer.get("lastSeen") or ""
        if isinstance(ls, dict) and "seconds" in ls:
            ls = dt.datetime.fromtimestamp(int(ls["seconds"]), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        last_seen = str(ls)
    ln = live_by_id.get(nid)
    entry = {
        "id": nid,
        "displayName": str(n.get("displayName") or nid),
        "mode": mode,
        "nodeName": nname,
        "localUpstream": lup,
        "online": online,
        "wireguardIp": wg_ip,
        "lastSeen": last_seen,
    }
    if isinstance(ln, dict):
        entry["reachable"] = bool(ln.get("reachable", False))
        if ln.get("reachable"):
            entry["activeSessions"] = int(ln.get("activeSessions", 0))
            entry["effectiveMaxSessions"] = int(ln.get("effectiveMaxSessions", 0))
            entry["waitingCount"] = int(ln.get("waitingCount", 0))
            entry["draining"] = bool(ln.get("draining", False))
            entry["version"] = str(ln.get("version") or "")
    items.append(entry)

if as_json:
    print(json.dumps({
        "enabled": True,
        "slug": slug,
        "url": str(meta.get("url") or ""),
        "pooled": len(items) >= 2,
        "nodes": items,
    }, indent=2))
else:
    print(f"OSCAR Academy Pool ({len(items)} node(s) · {'academy-router' if len(items) >= 2 else 'direct'}) — {meta.get('url', '')}")
    print(f"{'NODE ID':<22} {'MODE':<15} {'PEER / UPSTREAM':<34} {'WG':<9} {'LIVE POOL'}")
    for it in items:
        target = f"{it['nodeName']}.oscar.internal:18445" if it["mode"] == "tunnel" else f"http://{it['localUpstream']}"
        wg_txt = "online" if it["online"] else "offline"
        if it.get("reachable"):
            pool_txt = f"{it['activeSessions']}/{it['effectiveMaxSessions']} seats"
            if it.get("waitingCount"):
                pool_txt += f" · {it['waitingCount']} waiting"
            if it.get("draining"):
                pool_txt += " · DRAINING"
        else:
            pool_txt = "—"
        print(f"{it['id']:<22} {it['mode']:<15} {target:<34} {wg_txt:<9} {pool_txt}")
PY
}

cmd_remove_academy() {
    require_initialized
    load_versions

    local req_slug="" dry_run="false" quiet="false"
    while (($# > 0)); do
        case $1 in
            --slug) req_slug=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --dry-run) dry_run="true"; shift ;;
            --quiet|-q) quiet="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for remove-academy: $1" ;;
        esac
    done

    if [[ -n $req_slug ]] && ! valid_academy_slug "$req_slug"; then
        fail "Invalid or reserved Academy slug '$req_slug'."
    fi

    local stored_slug=""
    local stored_nodes=()
    local stored_secrets=()
    local stored_ids=()
    if [[ -f $academy_file && ! -L $academy_file ]]; then
        local tag val
        while IFS=$'\t' read -r tag val; do
            case $tag in
                SLUG) stored_slug=$val ;;
                TUNNEL_NODE) [[ -n $val ]] && stored_nodes+=("$val") ;;
                SECRET_FILE) [[ -n $val ]] && stored_secrets+=("$val") ;;
                NODE_ID) [[ -n $val ]] && stored_ids+=("$val") ;;
            esac
        done < <(python3 - "$academy_file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
    if not isinstance(d, dict):
        raise SystemExit(0)
    slug = str(d.get("slug") or "").strip().lower()
    if slug:
        print(f"SLUG\t{slug}")
    raw_nodes = d.get("nodes")
    if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
        for n in raw_nodes:
            if not isinstance(n, dict):
                continue
            nid = str(n.get("id") or "").strip().lower()
            if nid:
                print(f"NODE_ID\t{nid}")
            mode = str(n.get("mode") or "tunnel").strip().lower()
            nname = str(n.get("nodeName") or "").strip().lower()
            if mode == "tunnel" and nname:
                print(f"TUNNEL_NODE\t{nname}")
            sec = str(n.get("secretFile") or "").strip()
            if sec:
                print(f"SECRET_FILE\t{sec}")
    else:
        mode = str(d.get("mode") or "tunnel").strip().lower()
        nname = str(d.get("nodeName") or "").strip().lower()
        if mode == "tunnel" and nname:
            print(f"TUNNEL_NODE\t{nname}")
except Exception:
    pass
PY
)
    fi

    if [[ -n $req_slug && -n $stored_slug && $req_slug != "$stored_slug" ]]; then
        fail "Configured OSCAR Academy slug is '$stored_slug', not '$req_slug'."
    fi

    local target_slug="${req_slug:-${stored_slug:-academy}}"
    if ((${#stored_nodes[@]} > 0)); then
        local sn
        for sn in "${stored_nodes[@]}"; do
            if [[ $dry_run == true ]]; then
                if [[ $quiet != true ]]; then
                    info "[dry-run] Would delete Headscale Academy node $sn (tag:oscar-academy) and remove Caddy route."
                fi
            else
                delete_headscale_academy_nodes_by_hostname "$sn"
            fi
        done
    fi

    rm -f -- \
        "$academy_file" \
        "$caddy_sites_dir/$target_slug.caddy" \
        "$caddy_site_secrets_dir/$target_slug.caddy" \
        "$caddy_site_secrets_dir/$target_slug-router.caddy" \
        "$academy_secrets_dir/$target_slug.txt" \
        "$tokens_dir/$target_slug.key"
    if ((${#stored_secrets[@]} > 0)); then
        local sf_item
        for sf_item in "${stored_secrets[@]}"; do
            if [[ $sf_item != */* && $sf_item != *..* ]]; then
                rm -f -- "$academy_secrets_dir/$sf_item"
            fi
        done
    fi
    if ((${#stored_ids[@]} > 0)); then
        local nid_item
        for nid_item in "${stored_ids[@]}"; do
            rm -f -- "$tokens_dir/academy-node-$nid_item.key"
        done
    fi

    write_compose_env
    sync_academy_router_runtime_files
    render_authentik_blueprint
    render_all_site_caddyfiles
    render_portal_html
    sync_console_runtime_files
    if [[ $quiet == true ]]; then
        reload_caddy_if_running "$dry_run" >/dev/null
    else
        reload_caddy_if_running "$dry_run"
    fi
    if [[ $dry_run != true ]]; then
        if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
            run_compose --profile academy-pool stop academy-router >/dev/null 2>&1 || true
            run_compose --profile academy-pool rm -f academy-router >/dev/null 2>&1 || true
        fi
        publish_host_status
    fi
    if [[ $quiet != true ]]; then
        info "Removed OSCAR Academy '$target_slug'."
    fi
}

cmd_academy_status() {
    require_initialized
    load_versions

    local json_out="false"
    while (($# > 0)); do
        case $1 in
            --json) json_out="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "Unknown option for academy-status: $1" ;;
        esac
    done

    local nodes_raw="[]"
    if [[ -f $academy_file && ! -L $academy_file ]]; then
        if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
            if run_compose ps --status running --services 2>/dev/null | grep -Fxq headscale; then
                nodes_raw=$(run_compose exec -T headscale headscale nodes list -o json 2>/dev/null || printf '[]')
            fi
        fi
    fi

    python3 - "$academy_file" "$console_data_dir/status.json" "$nodes_raw" "$json_out" <<'PY'
import datetime as dt
import json
import pathlib
import sys

meta_path, status_path, nodes_raw, json_flag = sys.argv[1:5]
as_json = json_flag == "true"

meta_p = pathlib.Path(meta_path)
if not meta_p.is_file() or meta_p.is_symlink():
    if as_json:
        print(json.dumps({"enabled": False}, indent=2))
    else:
        print("OSCAR Academy Status : disabled")
        print("Configure with       : sudo ./oscar-hub.sh add-academy")
    sys.exit(0)

try:
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
except Exception:
    meta = {}

if not isinstance(meta, dict) or not meta.get("enabled"):
    if as_json:
        print(json.dumps({"enabled": False}, indent=2))
    else:
        print("OSCAR Academy Status : disabled")
        print("Configure with       : sudo ./oscar-hub.sh add-academy")
    sys.exit(0)

slug = str(meta.get("slug") or "academy")
display_name = str(meta.get("displayName") or "OSCAR Academy")
raw_nodes = meta.get("nodes")
if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
    cfg_nodes = [n for n in raw_nodes if isinstance(n, dict)]
else:
    m0 = str(meta.get("mode") or "tunnel")
    n0 = str(meta.get("nodeName") or "oscar-academy") if m0 == "tunnel" else ""
    cfg_nodes = [{
        "id": n0 if n0 else slug,
        "displayName": display_name,
        "mode": m0,
        "nodeName": n0,
        "localUpstream": str(meta.get("localUpstream") or "") if m0 == "local-upstream" else "",
    }]

mode = str(cfg_nodes[0].get("mode") or meta.get("mode") or "tunnel")
node_name = str(cfg_nodes[0].get("nodeName") or meta.get("nodeName") or "oscar-academy") if mode == "tunnel" else ""
local_upstream = str(cfg_nodes[0].get("localUpstream") or meta.get("localUpstream") or "") if mode == "local-upstream" else ""
url = str(meta.get("url") or "")
maint_mode = bool(meta.get("maintenanceMode", False))
maint_reason = str(meta.get("maintenanceReason") or "")

wg_nodes = []
try:
    parsed_live = json.loads(nodes_raw.strip() or "[]")
    if isinstance(parsed_live, list) and parsed_live:
        wg_nodes = parsed_live
except Exception:
    wg_nodes = []
st_p = pathlib.Path(status_path)
st_data = {}
if st_p.is_file() and not st_p.is_symlink():
    try:
        parsed_st = json.loads(st_p.read_text(encoding="utf-8"))
        if isinstance(parsed_st, dict):
            st_data = parsed_st
    except Exception:
        pass
if not wg_nodes and isinstance(st_data.get("wireguardNodes"), list):
    wg_nodes = st_data["wireguardNodes"]

def lookup_peer(target_name: str):
    target = target_name.lower()
    for n in wg_nodes:
        if not isinstance(n, dict):
            continue
        nm = str(n.get("name") or "").lower()
        gn = str(n.get("given_name") or n.get("givenName") or "").lower()
        if target and (nm == target or gn == target):
            ip = ""
            ips = n.get("ip_addresses") or n.get("ipAddresses") or []
            if isinstance(ips, list):
                ip = next((str(i) for i in ips if "." in str(i)), "")
            if not ip:
                ip = str(n.get("ipv4") or "")
            ls = n.get("last_seen") or n.get("lastSeen") or ""
            if isinstance(ls, dict) and "seconds" in ls:
                ls = dt.datetime.fromtimestamp(int(ls["seconds"]), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return True, bool(n.get("online", False)), ip, str(ls)
    return False, False, "", ""

resolved_nodes = []
for n in cfg_nodes:
    nm_mode = str(n.get("mode") or "tunnel")
    nid = str(n.get("id") or n.get("nodeName") or slug)
    nname = str(n.get("nodeName") or nid) if nm_mode == "tunnel" else ""
    lup = str(n.get("localUpstream") or "") if nm_mode == "local-upstream" else ""
    if nm_mode == "tunnel":
        p_found, p_online, p_ip, p_ls = lookup_peer(nname)
    else:
        p_found, p_online, p_ip, p_ls = True, True, "", ""
    resolved_nodes.append({
        "id": nid,
        "displayName": str(n.get("displayName") or nid),
        "mode": nm_mode,
        "nodeName": nname,
        "localUpstream": lup,
        "peerEnrolled": p_found if nm_mode == "tunnel" else None,
        "online": p_online,
        "wireguardIp": p_ip,
        "lastSeen": p_ls,
    })

peer_found = bool(resolved_nodes[0]["peerEnrolled"]) if resolved_nodes[0]["mode"] == "tunnel" else False
peer_online = any(r["online"] for r in resolved_nodes)
peer_ip = resolved_nodes[0]["wireguardIp"]
peer_last_seen = resolved_nodes[0]["lastSeen"]
pooled = len(resolved_nodes) >= 2

result = {
    "enabled": True,
    "slug": slug,
    "displayName": display_name,
    "url": url,
    "mode": mode,
    "pooled": pooled,
    "online": peer_online,
    "nodeName": node_name,
    "localUpstream": local_upstream,
    "peerEnrolled": peer_found if mode == "tunnel" else None,
    "wireguardIp": peer_ip,
    "lastSeen": peer_last_seen,
    "nodes": resolved_nodes,
    "maintenanceMode": maint_mode,
    "maintenanceReason": maint_reason,
}
academy_live = st_data.get("academyLive") if isinstance(st_data.get("academyLive"), dict) else None
if academy_live is not None:
    result["live"] = academy_live

if as_json:
    print(json.dumps(result, indent=2))
else:
    print("OSCAR Academy Status : enabled")
    print(f"Display Name         : {display_name}")
    print(f"Academy URL          : {url}")
    print(f"Slug                 : {slug}")
    if pooled:
        online_cnt = sum(1 for r in resolved_nodes if r["online"])
        print(f"Routing Mode         : academy-pool ({len(resolved_nodes)} nodes via academy-router, {online_cnt} online)")
        for r in resolved_nodes:
            tgt = f"{r['nodeName']}.oscar.internal:18445" if r["mode"] == "tunnel" else f"http://{r['localUpstream']}"
            st_lbl = "online" if r["online"] else "offline"
            ip_extra = f" ({r['wireguardIp']})" if r["wireguardIp"] else ""
            print(f"  - {r['id']:<18} [{r['mode']}] {tgt} -> {st_lbl}{ip_extra}")
    else:
        print(f"Upstream Mode        : {mode}")
        if mode == "tunnel":
            print(f"WireGuard Peer       : {node_name}.oscar.internal:18445")
            if peer_found:
                state_txt = "online" if peer_online else "offline"
                extra = f" ({peer_ip})" if peer_ip else ""
                print(f"Peer Status          : {state_txt}{extra}")
            else:
                print("Peer Status          : offline (not enrolled yet)")
        else:
            print(f"Local Upstream       : http://{local_upstream}")
    if academy_live is not None:
        act = academy_live.get("activeSessions", 0)
        eff = academy_live.get("effectiveMaxSessions", 0)
        wait = academy_live.get("waitingCount", 0)
        ver = academy_live.get("version") or ""
        parts = [f"{act} / {eff} seats"]
        if wait:
            parts.append(f"{wait} waiting")
        if pooled and academy_live.get("totalNodes"):
            parts.append(f"{academy_live.get('healthyNodes', 0)}/{academy_live['totalNodes']} nodes")
        if academy_live.get("draining"):
            reason = academy_live.get("drainReason") or "draining"
            parts.append(f"DRAINING ({reason})")
        if ver:
            parts.append(f"OSCAR {ver}")
        print(f"Live Pool            : {' · '.join(parts)}")
    if maint_mode:
        print(f"Maintenance Mode     : ON ({maint_reason or 'default'})")
    else:
        print("Maintenance Mode     : off")
PY
}

cmd_invite_user() {
    require_initialized
    load_versions

    local username="" email="" group="oscar-operators" display_name="" site_slug="" dry_run="false"
    if (($# > 0)) && [[ $1 != --* ]]; then
        username=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        shift
    fi
    while (($# > 0)); do
        case $1 in
            --email) email=${2:-}; shift 2 ;;
            --group) group=${2:-}; shift 2 ;;
            --role)
                case "${2:-}" in
                    admin|oscar-admins) group="oscar-admins" ;;
                    operator|oscar-operators) group="oscar-operators" ;;
                    viewer|oscar-viewers) group="oscar-viewers" ;;
                    *) fail "Invalid --role '${2:-}' (use admin, operator, or viewer)." ;;
                esac
                shift 2
                ;;
            --name) display_name=${2:-}; shift 2 ;;
            --site) site_slug=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]'); shift 2 ;;
            --dry-run) dry_run="true"; shift ;;
            *) fail "Unknown option for invite-user: $1" ;;
        esac
    done

    [[ -n $username ]] || fail "Username is required (e.g. ./oscar-hub.sh invite-user j.rivera --email j.rivera@example.org)."
    valid_username "$username" || fail "Invalid username: $username"
    if [[ $username == akadmin || $username == ak-outpost-* ]]; then
        fail "Protected bootstrap and outpost accounts cannot be modified via invite-user."
    fi
    [[ -n $email ]] || fail "--email <user@org.tld> is required."
    valid_email "$email" || fail "Invalid email: $email"
    case $group in
        oscar-admins|oscar-operators|oscar-viewers) ;;
        *) fail "Invalid --group '$group' (use oscar-admins, oscar-operators, or oscar-viewers)." ;;
    esac
    [[ -n $display_name ]] || display_name="$username"
    valid_display_name "$display_name" true || fail "Display name must be <= 100 chars without control characters or newlines."

    local hub_domain
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    if [[ -z $site_slug ]]; then
        local first_site
        for first_site in "$sites_dir"/*.env; do
            [[ -f $first_site ]] || continue
            site_slug=$(read_kv "$first_site" SITE_SLUG)
            break
        done
    elif ! valid_slug "$site_slug"; then
        fail "Invalid --site slug: $site_slug"
    fi

    local video_url="https://$hub_domain/"
    if [[ -n $site_slug ]]; then
        video_url="https://$site_slug.$hub_domain/video-guides/index.html#34-start-training-sandbox-and-academy"
    fi

    if [[ $dry_run == true ]]; then
        info "[dry-run] Would create/update Authentik user '$username' ($email) in '$group' and mint a 1-tap Passkey link."
        printf 'Step 1 (Passkey Setup): https://auth.%s/if/flow/oscar-passkey-onboarding/?flow_token=<generated>\n' "$hub_domain"
        printf 'Step 2 (Sandbox Video): %s\n' "$video_url"
        return 0
    fi

    local recovery_url
    # Pass token file path rather than raw API token in sys.argv (H-18)
    recovery_url=$(python3 - "$hub_domain" "$secrets_dir/authentik-api-token.txt" "$username" "$email" "$display_name" "$group" <<'PY'
import json, sys, urllib.error, urllib.parse, urllib.request

hub_domain, token_file, username, email, display_name, group_name = sys.argv[1:7]
with open(token_file, "r", encoding="utf-8") as tf:
    token = tf.read().strip()
base = f"https://auth.{hub_domain}/api/v3"
oscar_group_names = ("oscar-admins", "oscar-operators", "oscar-viewers")

def api(method, path, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}

oscar_pks = {}
for gname in oscar_group_names:
    res = api("GET", f"/core/groups/?name={urllib.parse.quote(gname)}").get("results", [])
    for item in res:
        if item.get("name") == gname:
            oscar_pks[gname] = item["pk"]
            break

group_pk = oscar_pks.get(group_name)
if not group_pk:
    sys.exit(f"Authentik group '{group_name}' not found.")
oscar_pk_set = set(oscar_pks.values())

users = api("GET", f"/core/users/?username={urllib.parse.quote(username)}").get("results", [])
if users:
    user = users[0]
    uname = str(user.get("username") or "").lower()
    if uname == "akadmin" or uname.startswith("ak-outpost-") or user.get("type") == "service_account" or user.get("is_superuser"):
        sys.exit("Refusing to modify protected superuser or service account via invite-user.")
    uid = user["pk"]
    prior_groups = list(user.get("groups") or [])
    # Strip prior OSCAR role groups before assigning target group so demotions take effect (M-13)
    kept_groups = [g for g in prior_groups if g not in oscar_pk_set]
    kept_groups.append(group_pk)
    api("PATCH", f"/core/users/{uid}/", {
        "name": display_name,
        "email": email,
        "is_active": True,
        "groups": kept_groups,
    })
    if set(prior_groups) != set(kept_groups):
        try:
            sess = api("GET", f"/core/authenticated_sessions/?user__username={urllib.parse.quote(uname)}&page_size=100")
            for item in sess.get("results", []) if isinstance(sess, dict) else []:
                if item.get("user") != uid:
                    continue
                suuid = item.get("uuid")
                if suuid:
                    try:
                        api("DELETE", f"/core/authenticated_sessions/{suuid}/")
                    except Exception:
                        pass
        except Exception:
            pass
else:
    user = api("POST", "/core/users/", {
        "username": username,
        "name": display_name,
        "email": email,
        "is_active": True,
        "type": "internal",
        "groups": [group_pk],
    })
    uid = user["pk"]

rec = api("POST", f"/core/users/{uid}/recovery/", {"token_duration": "hours=72"})
link = str(rec.get("link") or "").strip()
if not link:
    sys.exit("Authentik recovery endpoint did not return a link.")
parsed = urllib.parse.urlsplit(link)
path = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
query = f"?{parsed.query}" if parsed.query else ""
link = f"https://auth.{hub_domain}{path}{query}"
print(link)
PY
)

    cat <<EOF

========================================================================
Ready-to-Send 2-Step Onboarding Email
========================================================================
To:      $email
Subject: Your OSCAR Passkey Setup & Training Sandbox Quick-Start

Hello $display_name,

Your OSCAR account ($username, role group: $group) is ready.

Step 1 — Set up your 1-tap Passkey (single-use link, valid 72 hours):
  $recovery_url

Step 2 — Watch the 46-second video showing how to launch the Practice Sandbox & interactive labs:
  $video_url

Hub Portal (all assigned OSCAR sites):
  https://$hub_domain/
========================================================================
EOF
}

cmd_apply_acl() {
    require_initialized
    local dry_run="false"
    while (($# > 0)); do
        case $1 in
            --dry-run) dry_run="true"; shift ;;
            *) fail "Unknown option for apply-acl: $1" ;;
        esac
    done
    if [[ $dry_run == true ]]; then
        info "[dry-run] Would apply $headscale_cfg_dir/acl.hujson to Headscale."
        return 0
    fi
    if grep -Fq '"tag:oscar-academy"' "$headscale_cfg_dir/acl.hujson" 2>/dev/null; then
        ensure_headscale_user_id oscar-academy >/dev/null
    fi
    run_compose exec -T headscale headscale policy set -f /etc/headscale/acl.hujson
    info "Applied Headscale ACL policy from $headscale_cfg_dir/acl.hujson."
}

cmd_status() {
    require_initialized
    load_versions
    local hub_domain
    hub_domain=$(read_kv "$config_file" HUB_DOMAIN)
    printf 'Hub Domain        : %s\n' "$hub_domain"
    printf 'Hub Control UI    : https://%s/\n' "$hub_domain"
    printf 'Authentik Admin   : https://auth.%s/if/admin/\n' "$hub_domain"
    printf 'WireGuard Control : https://vpn.%s\n' "$hub_domain"
    printf 'Pinned Versions   : Headscale %s | Tailscale %s | Caddy %s | Authentik %s | Postgres %s | Python %s | Go %s\n' \
        "$HEADSCALE_VERSION" "$TAILSCALE_VERSION" "$CADDY_VERSION" "$AUTHENTIK_VERSION" "$POSTGRES_VERSION" "$PYTHON_VERSION" "$GOLANG_VERSION"
    printf 'Registered Sites  :\n'
    local found=false site_file slug
    for site_file in "$sites_dir"/*.env; do
        [[ -f $site_file ]] || continue
        found=true
        slug=$(read_kv "$site_file" SITE_SLUG)
        printf '  - %s (https://%s.%s | sandbox: https://%s-sandbox.%s)\n' \
            "$slug" "$slug" "$hub_domain" "$slug" "$hub_domain"
    done
    [[ $found == true ]] || printf '  (none yet — run sudo ./oscar-hub.sh add-site <slug>)\n'

    local ac_slug
    ac_slug=$(get_configured_academy_slug)
    if [[ -n $ac_slug ]]; then
        printf 'OSCAR Academy     : enabled (https://%s.%s/ — run ./oscar-hub.sh academy-status for details)\n' \
            "$ac_slug" "$hub_domain"
    else
        printf 'OSCAR Academy     : disabled\n'
    fi

    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        printf '\nContainers:\n'
        run_compose ps || true
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq headscale; then
            printf '\nHeadscale WireGuard Nodes:\n'
            run_compose exec -T headscale headscale nodes list || true
        fi
    fi
}

cmd_backup() {
    require_initialized
    load_versions
    local out_dir="$backups_dir" passphrase_file="" unencrypted="false"
    while (($# > 0)); do
        case $1 in
            --output) out_dir=${2:-}; shift 2 ;;
            --passphrase-file|--key-file) passphrase_file=${2:-}; shift 2 ;;
            --unencrypted) unencrypted="true"; shift ;;
            *) fail "Unknown option for backup: $1" ;;
        esac
    done
    [[ ! -L $out_dir ]] || fail "Refusing to write backups into symlink directory: $out_dir"
    mkdir -p "$out_dir"
    chmod 0750 "$out_dir"

    local ts work_dir payload_dir archive_path staged_archive
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    # Stage temporary backup files inside root-only state_dir (never inside backups_dir visible to hub-console)
    work_dir=$(mktemp -d "$state_dir/.hub-backup-$ts.XXXXXX")
    chmod 0700 "$work_dir"
    _CLEANUP_PATHS+=("$work_dir")
    payload_dir="$work_dir/payload"
    mkdir -p "$payload_dir"
    chmod 0700 "$payload_dir"

    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        if run_compose ps --status running --services 2>/dev/null | grep -Fxq authentik-postgres; then
            info "Dumping Authentik PostgreSQL database..."
            run_compose exec -T authentik-postgres pg_dump -U authentik -d authentik --clean --if-exists >"$payload_dir/authentik.sql"
        fi
        if docker volume inspect oscar-hub_headscale_data >/dev/null 2>&1; then
            info "Archiving Headscale state volume..."
            docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
                -v oscar-hub_headscale_data:/src:ro \
                -v "$payload_dir:/dst" \
                "$(postgres_image_ref)" \
                tar -C /src -czf /dst/headscale-data.tar.gz .
        fi
    fi

    # Exclude container-writable ./console, ephemeral ./academy-router (regenerated cleanly on restore), and ./backups (C-8)
    tar -C "$state_dir" \
        --exclude='./backups' \
        --exclude='./console' \
        --exclude='./academy-router' \
        --exclude='./.academy-router-staging' \
        --exclude='./.hub-backup-*' \
        --exclude='./.hub-restore.*' \
        --exclude='./.pre-versions.*' \
        -czf "$payload_dir/state.tar.gz" .
    tar -C "$payload_dir" -czf "$work_dir/bundle.tar.gz" .

    if [[ $unencrypted != true ]]; then
        command -v openssl >/dev/null 2>&1 || fail "openssl is required to create encrypted Hub backups (or pass --unencrypted for root-only CLI backup)."
        local key_file="$passphrase_file"
        if [[ -z $key_file ]]; then
            ensure_secret_file "$secrets_dir/hub-backup-key.txt" 32 >/dev/null
            key_file="$secrets_dir/hub-backup-key.txt"
        fi
        [[ -f $key_file && ! -L $key_file ]] || fail "Backup key/passphrase file does not exist or is a symlink: $key_file"
        archive_path="$out_dir/oscar-hub-backup-$ts.tar.gz.enc"
        staged_archive="$work_dir/archive.tar.gz.enc"
        openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
            -in "$work_dir/bundle.tar.gz" \
            -out "$staged_archive" \
            -pass "file:$key_file"
        if [[ $(id -u) -eq 0 ]]; then
            chown -h 0:10003 "$out_dir" "$staged_archive"
            chmod 0640 "$staged_archive"
        else
            chmod 0600 "$staged_archive"
        fi
        mv -f -- "$staged_archive" "$archive_path"
        info "Encrypted Hub backup written to $archive_path"
        info "Disaster-recovery key file (store securely off-box): $key_file"
    else
        archive_path="$out_dir/oscar-hub-backup-$ts.tar.gz"
        staged_archive="$work_dir/bundle.tar.gz"
        if [[ $(id -u) -eq 0 ]]; then
            chown -h 0:0 "$staged_archive"
            chmod 0600 "$staged_archive"
        else
            chmod 0600 "$staged_archive"
        fi
        mv -f -- "$staged_archive" "$archive_path"
        info "Unencrypted root-only Hub backup written to $archive_path (0600 root:root; not downloadable via web console)"
    fi
    rm -rf -- "$work_dir"
    LAST_BACKUP_ARCHIVE="$archive_path"
}

cmd_restore() {
    require_initialized
    load_versions
    local archive="" no_safety_backup="false" passphrase_file=""
    if (($# > 0)) && [[ $1 != --* ]]; then
        archive=$1
        shift
    fi
    while (($# > 0)); do
        case $1 in
            --no-safety-backup) no_safety_backup="true"; shift ;;
            --passphrase-file|--key-file) passphrase_file=${2:-}; shift 2 ;;
            *) fail "Unknown option for restore: $1" ;;
        esac
    done
    [[ -n $archive && -f $archive && ! -L $archive ]] || fail "Backup archive path is required, must exist, and must not be a symlink."

    local work_dir outer_tar extracted_dir
    work_dir=$(mktemp -d "$state_dir/.hub-restore.XXXXXX")
    chmod 0700 "$work_dir"
    _CLEANUP_PATHS+=("$work_dir")
    extracted_dir="$work_dir/extracted"
    mkdir -p "$extracted_dir"
    chmod 0700 "$extracted_dir"

    if [[ $archive == *.enc ]]; then
        command -v openssl >/dev/null 2>&1 || fail "openssl is required to decrypt $archive."
        local key_file="$passphrase_file"
        if [[ -z $key_file ]]; then
            key_file="$secrets_dir/hub-backup-key.txt"
        fi
        [[ -f $key_file && ! -L $key_file ]] || fail "Backup decryption key file missing: $key_file (provide --passphrase-file <path>)."
        outer_tar="$work_dir/decrypted.tar.gz"
        openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
            -in "$archive" \
            -out "$outer_tar" \
            -pass "file:$key_file" || fail "Failed to decrypt Hub backup archive (wrong key/passphrase or corrupted file)."
    else
        outer_tar="$archive"
    fi

    # Pre-validate outer and inner tar archives before stopping services or extracting (C-8)
    validate_tar_archive "$outer_tar" outer
    safe_extract_tar_archive "$outer_tar" "$extracted_dir" outer
    [[ -f "$extracted_dir/state.tar.gz" && ! -L "$extracted_dir/state.tar.gz" ]] || fail "Invalid Hub backup archive: missing state.tar.gz"
    validate_tar_archive "$extracted_dir/state.tar.gz" state
    if [[ -f "$extracted_dir/headscale-data.tar.gz" ]]; then
        validate_tar_archive "$extracted_dir/headscale-data.tar.gz" volume
    fi

    if [[ $no_safety_backup != true ]]; then
        info "Creating automatic pre-restore emergency snapshot..."
        cmd_backup
    fi

    info "Stopping Hub Console, Academy Router, Caddy, Authentik, and Headscale services for consistent restore..."
    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        run_compose --profile academy-pool stop academy-router hub-console caddy authentik-worker authentik-server headscale hub-tailscale >/dev/null 2>&1 || true
    fi

    info "Purging post-backup site definitions and route secrets before state extraction..."
    local purge_dir
    for purge_dir in "$sites_dir" "$caddy_sites_dir" "$site_tunnel_secrets_dir" "$caddy_site_secrets_dir" "$academy_secrets_dir"; do
        if [[ -d $purge_dir && ! -L $purge_dir ]]; then
            find "$purge_dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
        fi
    done
    if [[ -d $academy_router_dir && ! -L $academy_router_dir ]]; then
        chmod 0750 "$academy_router_dir" "$academy_router_dir/secrets" 2>/dev/null || true
        rm -rf -- "$academy_router_dir"
    fi

    info "Restoring Hub state directory (O_NOFOLLOW extraction; excluding container-writable console/data & backups)..."
    safe_extract_tar_archive "$extracted_dir/state.tar.gz" "$state_dir" state

    # Re-apply canonical permissions on restored directories & unprivileged tunnel state
    chmod 0700 "$state_dir" "$secrets_dir" "$site_tunnel_secrets_dir" "$academy_secrets_dir" "$tokens_dir" "$rendered_dir" "$sites_dir" "$ts_state_dir" "$caddy_site_secrets_dir" 2>/dev/null || true
    chmod 0755 "$headscale_cfg_dir" "$caddy_dir" "$caddy_sites_dir" "$portal_dir" 2>/dev/null || true
    chmod 0644 "$headscale_cfg_dir/config.yaml" "$headscale_cfg_dir/acl.hujson" 2>/dev/null || true
    if [[ $(id -u) -eq 0 ]]; then
        chown -R 10002:10002 "$ts_state_dir" 2>/dev/null || true
        if [[ -f "$secrets_dir/hub-tailscale-auth-key.txt" && ! -L "$secrets_dir/hub-tailscale-auth-key.txt" ]]; then
            chown -h 10002:10002 "$secrets_dir/hub-tailscale-auth-key.txt"
            chmod 0400 "$secrets_dir/hub-tailscale-auth-key.txt"
        fi
    fi

    if [[ -f "$extracted_dir/headscale-data.tar.gz" ]] && command -v docker >/dev/null 2>&1 && docker volume inspect oscar-hub_headscale_data >/dev/null 2>&1; then
        info "Restoring Headscale state volume..."
        docker run --rm --cap-drop ALL --security-opt no-new-privileges:true \
            -v oscar-hub_headscale_data:/dst \
            -v "$extracted_dir:/src:ro" \
            "$(postgres_image_ref)" \
            sh -ec 'rm -rf /dst/* /dst/.[!.]* /dst/..?* 2>/dev/null || true; tar -oxzf /src/headscale-data.tar.gz -C /dst'
    fi

    if [[ -f "$extracted_dir/authentik.sql" ]] && command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]]; then
        info "Restoring Authentik PostgreSQL database (resetting public schema before replay)..."
        run_compose up --detach --wait authentik-postgres
        run_compose exec -T authentik-postgres psql -v ON_ERROR_STOP=1 -U authentik -d authentik \
            -c 'DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public AUTHORIZATION authentik;' >/dev/null
        run_compose exec -T authentik-postgres psql -v ON_ERROR_STOP=1 -U authentik -d authentik <"$extracted_dir/authentik.sql" >/dev/null
    fi

    load_versions
    render_authentik_blueprint
    write_compose_env
    sync_academy_router_runtime_files
    render_all_site_caddyfiles
    render_portal_html
    sync_console_runtime_files

    if command -v docker >/dev/null 2>&1 && [[ -f $compose_env_file ]] && [[ ${OSCAR_HUB_RESTORE_SKIP_DOCKER:-0} != 1 ]]; then
        info "Restarting full Hub stack with healthchecks..."
        run_compose up --build --detach --wait --remove-orphans
        reload_caddy_if_running "false"
    fi
    publish_host_status
    info "Hub restore completed cleanly from $archive."
}

cmd_check_updates() {
    load_versions
    printf '%-14s %-16s %-16s\n' "Component" "Pinned" "Latest Upstream"
    printf '%-14s %-16s %-16s\n' "---------" "------" "---------------"
    python3 - "$HEADSCALE_VERSION" "$TAILSCALE_VERSION" "$CADDY_VERSION" "$AUTHENTIK_VERSION" <<'PY'
import json, sys, urllib.request

checks = [
    ("Headscale", sys.argv[1], "juanfont/headscale"),
    ("Tailscale", sys.argv[2], "tailscale/tailscale"),
    ("Caddy",     sys.argv[3], "caddyserver/caddy"),
    ("Authentik", sys.argv[4], "goauthentik/authentik"),
]
for name, pinned, repo in checks:
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"User-Agent": "oscar-federation-hub-update-check"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            latest = json.loads(r.read().decode("utf-8")).get("tag_name", "unknown")
    except Exception as exc:
        latest = f"unreachable ({type(exc).__name__})"
    print(f"{name:<14} {pinned:<16} {latest:<16}")
PY
    printf '\nTo apply tested updates safely with breaking-change checks & auto-rollback:\n'
    printf '  sudo ./oscar-hub.sh upgrade --pull\n'
}

verify_git_target_signature() {
    local target_ref=$1
    local signers_file="${OSCAR_HUB_GIT_ALLOWED_SIGNERS:-$state_dir/trusted-git-signers}"
    local git_sig_opts=()
    if [[ -f $signers_file && ! -L $signers_file ]]; then
        git_sig_opts=(-c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$signers_file")
    fi

    if git -C "$repo_root" "${git_sig_opts[@]}" verify-commit "$target_ref" >/dev/null 2>&1; then
        info "Verified cryptographic git commit signature on $target_ref."
        return 0
    fi

    local tag
    while IFS= read -r tag; do
        [[ -n $tag ]] || continue
        if git -C "$repo_root" "${git_sig_opts[@]}" verify-tag "$tag" >/dev/null 2>&1; then
            info "Verified cryptographic git tag signature '$tag' on $target_ref."
            return 0
        fi
    done < <(git -C "$repo_root" tag --points-at "$target_ref" 2>/dev/null || true)

    return 1
}

cmd_upgrade() {
    require_initialized
    verify_repo_ownership_when_root
    load_versions
    local skip_backup="false" dry_run="false" do_pull="false" allow_major_pg="false" allow_unsigned="false"
    while (($# > 0)); do
        case $1 in
            --pull) do_pull="true"; shift ;;
            --allow-unsigned) allow_unsigned="true"; shift ;;
            --skip-backup) skip_backup="true"; shift ;;
            --allow-major-postgres) allow_major_pg="true"; shift ;;
            --dry-run) dry_run="true"; shift ;;
            *) fail "Unknown option for upgrade: $1" ;;
        esac
    done

    local pre_versions_copy pre_commit=""
    pre_versions_copy=$(mktemp "$state_dir/.pre-versions.XXXXXX")
    cp -f -- "$versions_file" "$pre_versions_copy"
    _CLEANUP_PATHS+=("$pre_versions_copy")

    if [[ $do_pull == true && $dry_run != true ]]; then
        command -v git >/dev/null 2>&1 || fail "git is required for upgrade --pull."
        pre_commit=$(git -C "$repo_root" rev-parse HEAD)
        if [[ -n $(git -C "$repo_root" status --porcelain --untracked-files=no) ]]; then
            fail "Repository at $repo_root has uncommitted tracked changes; aborting --pull."
        fi
        info "Fetching latest tested ORNL Federation Hub release..."
        git -C "$repo_root" fetch --prune --tags origin
        local target_ref
        target_ref=$(git -C "$repo_root" rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null || printf 'origin/main')
        if ! git -C "$repo_root" merge-base --is-ancestor HEAD "$target_ref" >/dev/null 2>&1; then
            fail "Repository at $repo_root cannot fast-forward to $target_ref; aborting --pull."
        fi
        if [[ $allow_unsigned != true ]]; then
            if ! verify_git_target_signature "$target_ref"; then
                fail "Cryptographic git signature verification failed for '$target_ref' before pulling code as root. Configure trusted signing keys in $state_dir/trusted-git-signers (SSH) or root's GPG keyring, or pass --allow-unsigned explicitly after auditing the diff."
            fi
        else
            info "WARNING: --allow-unsigned break-glass flag specified; bypassing git signature verification."
        fi
        git -C "$repo_root" merge --ff-only "$target_ref"
        load_versions
    fi

    # Pre-flight breaking-change compatibility guard
    local live_pg_major=""
    if [[ $allow_major_pg != true && $dry_run != true ]]; then
        live_pg_major=$(detect_live_postgres_major)
    fi
    info "Running pre-flight breaking-change compatibility checks..."
    if ! python3 "$repo_root/console/compatibility.py" preflight "$pre_versions_copy" "$versions_file" "$live_pg_major"; then
        if [[ -n $pre_commit ]]; then
            git -C "$repo_root" reset --hard "$pre_commit" >/dev/null 2>&1 || true
        fi
        fail "Pre-flight breaking-change guard blocked this upgrade before modifying any running containers."
    fi

    render_authentik_blueprint
    write_compose_env
    sync_academy_router_runtime_files
    render_all_site_caddyfiles
    render_portal_html
    sync_console_runtime_files

    if [[ $dry_run == true ]]; then
        info "[dry-run] Pre-flight checks passed. Would back up Hub state, pull pinned images (Headscale $HEADSCALE_VERSION, Tailscale $TAILSCALE_VERSION, Caddy $CADDY_VERSION, Authentik $AUTHENTIK_VERSION, Postgres $POSTGRES_VERSION, Python $PYTHON_VERSION, Go $GOLANG_VERSION), build hub-console (and academy-router if pooled), and rolling-recreate containers."
        return 0
    fi

    info "Validating Docker Compose configuration..."
    run_compose config -q
    if run_compose ps --status running --services 2>/dev/null | grep -Fxq caddy; then
        info "Validating rendered Caddyfile syntax against updated Compose mounts before container update..."
        run_compose run --rm --no-deps -T --entrypoint caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
    fi

    LAST_BACKUP_ARCHIVE=""
    if [[ $skip_backup != true ]]; then
        cmd_backup
    fi

    info "Pulling pinned upstream images from versions.env..."
    run_compose pull --ignore-buildable
    info "Building unprivileged Hub Control Center (hub-console)..."
    run_compose build hub-console
    if (( $(get_academy_node_count) >= 2 )); then
        info "Building unprivileged Academy pool router (academy-router)..."
        run_compose build academy-router
    fi

    info "Recreating Hub containers with healthchecks..."
    if ! run_compose up --detach --wait --remove-orphans; then
        info "Container health verification failed during upgrade!"
        if [[ -n $pre_commit ]]; then
            info "Reverting repository checkout to $pre_commit..."
            git -C "$repo_root" reset --hard "$pre_commit" >/dev/null 2>&1 || true
        fi
        if [[ -n $LAST_BACKUP_ARCHIVE && -f $LAST_BACKUP_ARCHIVE ]]; then
            info "Automatically rolling back to pre-upgrade backup $LAST_BACKUP_ARCHIVE..."
            cmd_restore "$LAST_BACKUP_ARCHIVE" --no-safety-backup
            fail "Upgrade failed health verification and was automatically rolled back to pre-upgrade backup."
        fi
        fail "Upgrade failed health verification (no pre-upgrade backup available for automatic rollback)."
    fi

    reload_caddy_if_running "false"
    if [[ $(id -u) -eq 0 && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        cmd_install_agent
    else
        publish_host_status
    fi
    info "Hub upgrade completed cleanly."
    cmd_status
}

cmd_maintenance() {
    require_initialized
    load_versions
    local mode=${1:-status}
    (($# > 0)) && shift || true

    if [[ $mode == status ]]; then
        local filter_slug=${1:-}
        local sf slug display m_mode m_reason m_allow m_updated found=false
        for sf in "$sites_dir"/*.env; do
            [[ -f $sf ]] || continue
            slug=$(read_kv "$sf" SITE_SLUG)
            [[ -n $filter_slug && $slug != "$filter_slug" ]] && continue
            found=true
            display=$(read_kv "$sf" SITE_DISPLAY_NAME)
            m_mode=$(read_kv "$sf" MAINTENANCE_MODE)
            m_reason=$(read_kv "$sf" MAINTENANCE_REASON)
            m_allow=$(read_kv "$sf" MAINTENANCE_ALLOW_USERS)
            m_updated=$(read_kv "$sf" MAINTENANCE_UPDATED_AT)
            if [[ $m_mode == true ]]; then
                printf '  %-20s MAINTENANCE ON   reason=%s allowUsers=%s updated=%s (%s)\n' \
                    "$slug" "${m_reason:-default}" "${m_allow:-authentik-Admins-only}" "${m_updated:-unknown}" "$display"
            else
                printf '  %-20s MAINTENANCE OFF  (%s)\n' "$slug" "$display"
            fi
        done
        if [[ -f $academy_file && ! -L $academy_file ]]; then
            local ac_status_line
            ac_status_line=$(python3 - "$academy_file" "$filter_slug" <<'PY'
import json, sys
meta_path, filter_slug = sys.argv[1:3]
try:
    with open(meta_path, "r", encoding="utf-8") as fh:
        d = json.load(fh)
except Exception:
    sys.exit(0)
if not isinstance(d, dict) or not d.get("enabled"):
    sys.exit(0)
slug = str(d.get("slug") or "academy").strip().lower()
if filter_slug and slug != filter_slug:
    sys.exit(0)
display = str(d.get("displayName") or "OSCAR Academy")
if d.get("maintenanceMode"):
    reason = str(d.get("maintenanceReason") or "default")
    allow = ",".join(d.get("maintenanceAllowUsers") or []) or "authentik-Admins-only"
    updated = str(d.get("maintenanceUpdatedAt") or "unknown")
    print(f"  {slug:<20} MAINTENANCE ON   reason={reason} allowUsers={allow} updated={updated} ({display} [Academy])")
else:
    print(f"  {slug:<20} MAINTENANCE OFF  ({display} [Academy])")
PY
)
            if [[ -n $ac_status_line ]]; then
                found=true
                printf '%s\n' "$ac_status_line"
            fi
        fi
        [[ $found == true ]] || printf '  (no matching sites or Academy found)\n'
        return 0
    fi

    [[ $mode == on || $mode == off ]] || fail "Usage: oscar-hub.sh maintenance on|off|status <slug> [--reason \"...\"] [--allow-users \"u1,u2\"] [--dry-run]"

    local site_slug="" reason="" allow_users="" dry_run="false"
    while (($# > 0)); do
        case "$1" in
            --reason) reason=${2:-}; shift 2 ;;
            --allow-users|--allow-user) allow_users=${2:-}; shift 2 ;;
            --dry-run) dry_run="true"; shift ;;
            -*) fail "Unknown option for maintenance: $1" ;;
            *)
                if [[ -z $site_slug ]]; then
                    site_slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
                    shift
                else
                    fail "Unexpected argument for maintenance: $1"
                fi
                ;;
        esac
    done

    [[ -n $site_slug ]] || fail "Site or Academy slug is required (e.g. ./oscar-hub.sh maintenance $mode north-gate)."
    if ! valid_slug "$site_slug" && ! valid_academy_slug "$site_slug"; then
        fail "Invalid slug '$site_slug'."
    fi

    reason=$(printf '%s' "$reason" | tr '\r\n' '  ' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    ((${#reason} <= 160)) || fail "Maintenance reason must be <= 160 characters."
    if [[ -n $allow_users && ! $allow_users =~ ^[A-Za-z0-9._,-]+$ ]]; then
        fail "Invalid --allow-users list (use comma-separated usernames containing letters, digits, ., _, -)."
    fi

    local now_utc new_mode="false"
    now_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if [[ $mode == on ]]; then
        new_mode="true"
        [[ -n $reason ]] || reason="Down for scheduled maintenance / automated testing"
    else
        new_mode="false"
        reason=""
        allow_users=""
    fi

    local active_ac_slug
    active_ac_slug=$(get_configured_academy_slug)
    if [[ -n $active_ac_slug && $site_slug == "$active_ac_slug" && -f $academy_file && ! -L $academy_file ]]; then
        local ac_display
        ac_display=$(python3 - "$academy_file" "$new_mode" "$reason" "$allow_users" "$now_utc" <<'PY'
import json, os, sys
meta_path, mode_str, reason, allow_raw, now_utc = sys.argv[1:6]
with open(meta_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
enabled = mode_str == "true"
data["maintenanceMode"] = enabled
data["maintenanceReason"] = reason if enabled else ""
data["maintenanceAllowUsers"] = [u.strip() for u in allow_raw.split(",") if u.strip()] if enabled else []
data["maintenanceUpdatedAt"] = now_utc
data["updatedAt"] = now_utc
tmp = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as of:
        of.write(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, meta_path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print(str(data.get("displayName") or "OSCAR Academy"))
PY
)
        render_academy_caddyfile
        render_portal_html
        sync_console_runtime_files
        reload_caddy_if_running "$dry_run"
        if [[ $dry_run != true ]]; then
            publish_host_status
        fi
        if [[ $new_mode == true ]]; then
            info "Maintenance / Testing Mode ENABLED for OSCAR Academy '$site_slug' ($ac_display). Non-Hub-Admins will see a 503 Maintenance page; Hub Admins bypass."
        else
            info "Maintenance / Testing Mode DISABLED for OSCAR Academy '$site_slug' ($ac_display). Normal user access restored."
        fi
        return 0
    fi

    valid_slug "$site_slug" || fail "Invalid site slug '$site_slug'."
    local site_env="$sites_dir/$site_slug.env"
    [[ -f $site_env && ! -L $site_env ]] || fail "Site '$site_slug' is not registered on this Hub."

    local display trusted key_expires_epoch mobile_ingest
    display=$(read_kv "$site_env" SITE_DISPLAY_NAME)
    trusted=$(read_kv "$site_env" WITH_TRUSTED_HEADERS)
    key_expires_epoch=$(read_kv "$site_env" KEY_EXPIRES_EPOCH)
    mobile_ingest=$(read_kv "$site_env" MOBILE_INGEST_ENABLED)
    [[ -n $display ]] || display="OSCAR Site ($site_slug)"
    [[ -n $trusted ]] || trusted="true"
    [[ $mobile_ingest == true ]] || mobile_ingest="false"

    local tmp_env="$site_env.tmp.$$"
    {
        printf 'SITE_SLUG=%s\n' "$site_slug"
        printf 'SITE_DISPLAY_NAME=%s\n' "$display"
        printf 'WITH_TRUSTED_HEADERS=%s\n' "$trusted"
        printf 'TUNNEL_SECRET_SCOPE=per-site\n'
        [[ -n $key_expires_epoch ]] && printf 'KEY_EXPIRES_EPOCH=%s\n' "$key_expires_epoch"
        printf 'MOBILE_INGEST_ENABLED=%s\n' "$mobile_ingest"
        if [[ $new_mode == true ]]; then
            printf 'MAINTENANCE_MODE=true\n'
            printf 'MAINTENANCE_REASON=%s\n' "$reason"
            printf 'MAINTENANCE_ALLOW_USERS=%s\n' "$allow_users"
            printf 'MAINTENANCE_UPDATED_AT=%s\n' "$now_utc"
        else
            printf 'MAINTENANCE_MODE=false\n'
            printf 'MAINTENANCE_UPDATED_AT=%s\n' "$now_utc"
        fi
    } >"$tmp_env"
    chmod 0600 "$tmp_env"
    mv -f "$tmp_env" "$site_env"

    render_site_caddyfile "$site_slug" "$display" "$trusted" "$new_mode" "$reason" "$allow_users" "$mobile_ingest"
    render_portal_html
    sync_console_runtime_files
    reload_caddy_if_running "$dry_run"
    if [[ $dry_run != true ]]; then
        publish_host_status
    fi

    if [[ $new_mode == true ]]; then
        info "Maintenance / Testing Mode ENABLED for '$site_slug' ($display). Non-Hub-Admins will see a 503 Testing/Maintenance page; Hub Admins bypass."
    else
        info "Maintenance / Testing Mode DISABLED for '$site_slug' ($display). Normal user access restored."
    fi
}

cmd_mobile_ingest() {
    require_initialized
    local action=${1:-status}
    (($# > 0)) && shift || true

    if [[ $action == status ]]; then
        local filter_slug=""
        if (($# > 0)) && [[ $1 != --* ]]; then
            filter_slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        fi
        local found=false site_file slug display enabled
        for site_file in "$sites_dir"/*.env; do
            [[ -f $site_file && ! -L $site_file ]] || continue
            slug=$(read_kv "$site_file" SITE_SLUG)
            [[ -n $slug ]] || continue
            if [[ -n $filter_slug && $slug != "$filter_slug" ]]; then
                continue
            fi
            found=true
            display=$(read_kv "$site_file" SITE_DISPLAY_NAME)
            enabled=$(read_kv "$site_file" MOBILE_INGEST_ENABLED)
            if [[ $enabled == true ]]; then
                printf '  %-20s MOBILE INGEST ON   (%s)\n' "$slug" "${display:-$slug}"
            else
                printf '  %-20s MOBILE INGEST OFF  (%s)\n' "$slug" "${display:-$slug}"
            fi
        done
        [[ $found == true ]] || printf '  (no matching sites found)\n'
        return 0
    fi

    [[ $action == on || $action == off ]] || fail "Usage: oscar-hub.sh mobile-ingest on|off|status [<site-slug>] [--dry-run]"

    local site_slug="" dry_run="false"
    while (($# > 0)); do
        case "$1" in
            --dry-run) dry_run="true"; shift ;;
            --*) fail "Unknown option for mobile-ingest: $1" ;;
            *)
                [[ -z $site_slug ]] || fail "Unexpected extra argument for mobile-ingest: $1"
                site_slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
                shift
                ;;
        esac
    done
    [[ -n $site_slug ]] || fail "Site slug is required (e.g. ./oscar-hub.sh mobile-ingest on north-gate)."
    valid_slug "$site_slug" || fail "Invalid site slug '$site_slug'."

    local site_env="$sites_dir/$site_slug.env"
    [[ -f $site_env && ! -L $site_env ]] || fail "Site '$site_slug' is not registered on this Hub."

    local new_enabled="false"
    [[ $action == on ]] && new_enabled="true"

    local display trusted key_expires_epoch m_mode m_reason m_allow m_updated
    display=$(read_kv "$site_env" SITE_DISPLAY_NAME)
    trusted=$(read_kv "$site_env" WITH_TRUSTED_HEADERS)
    key_expires_epoch=$(read_kv "$site_env" KEY_EXPIRES_EPOCH)
    m_mode=$(read_kv "$site_env" MAINTENANCE_MODE)
    m_reason=$(read_kv "$site_env" MAINTENANCE_REASON)
    m_allow=$(read_kv "$site_env" MAINTENANCE_ALLOW_USERS)
    m_updated=$(read_kv "$site_env" MAINTENANCE_UPDATED_AT)
    [[ -n $display ]] || display="OSCAR Site ($site_slug)"
    [[ -n $trusted ]] || trusted="true"
    [[ $m_mode == true ]] || m_mode="false"

    local tmp_env="$site_env.tmp.$$"
    {
        printf 'SITE_SLUG=%s\n' "$site_slug"
        printf 'SITE_DISPLAY_NAME=%s\n' "$display"
        printf 'WITH_TRUSTED_HEADERS=%s\n' "$trusted"
        printf 'TUNNEL_SECRET_SCOPE=per-site\n'
        [[ -n $key_expires_epoch ]] && printf 'KEY_EXPIRES_EPOCH=%s\n' "$key_expires_epoch"
        printf 'MOBILE_INGEST_ENABLED=%s\n' "$new_enabled"
        if [[ $m_mode == true ]]; then
            printf 'MAINTENANCE_MODE=true\n'
            printf 'MAINTENANCE_REASON=%s\n' "$m_reason"
            printf 'MAINTENANCE_ALLOW_USERS=%s\n' "$m_allow"
            [[ -n $m_updated ]] && printf 'MAINTENANCE_UPDATED_AT=%s\n' "$m_updated"
        elif [[ -n $m_updated ]]; then
            printf 'MAINTENANCE_MODE=false\n'
            printf 'MAINTENANCE_UPDATED_AT=%s\n' "$m_updated"
        fi
    } >"$tmp_env"
    chmod 0600 "$tmp_env"
    mv -f "$tmp_env" "$site_env"

    render_site_caddyfile "$site_slug" "$display" "$trusted" "$m_mode" "$m_reason" "$m_allow" "$new_enabled"
    sync_console_runtime_files
    reload_caddy_if_running "$dry_run"

    if [[ $new_enabled == true ]]; then
        info "OSCAR-MIKE mobile ingest route ENABLED for '$site_slug' ($display). Only GET/POST /sensorhub/buckets/mobile/<lane>[/live|/event[/<id>]] bypasses Authentik forward-auth (SSO headers stripped); all other routes stay Authentik-protected."
    else
        info "OSCAR-MIKE mobile ingest route DISABLED for '$site_slug' ($display)."
    fi
}

subcommand=${1:-}
(($# > 0)) && shift || true
case $subcommand in
    install-prereqs) cmd_install_prereqs "$@" ;;
    init) cmd_init "$@" ;;
    add-site) cmd_add_site "$@" ;;
    remove-site) cmd_remove_site "$@" ;;
    add-academy) cmd_add_academy "$@" ;;
    remove-academy) cmd_remove_academy "$@" ;;
    academy-status) cmd_academy_status "$@" ;;
    academy-node-add) cmd_academy_node_add "$@" ;;
    academy-node-remove) cmd_academy_node_remove "$@" ;;
    academy-list) cmd_academy_list "$@" ;;
    maintenance) cmd_maintenance "$@" ;;
    mobile-ingest) cmd_mobile_ingest "$@" ;;
    invite-user) cmd_invite_user "$@" ;;
    apply-acl) cmd_apply_acl "$@" ;;
    status) cmd_status "$@" ;;
    backup) cmd_backup "$@" ;;
    restore) cmd_restore "$@" ;;
    check-updates) cmd_check_updates "$@" ;;
    upgrade) cmd_upgrade "$@" ;;
    install-agent) cmd_install_agent "$@" ;;
    agent-tick) cmd_agent_tick "$@" ;;
    -h|--help|"") usage ;;
    *) fail "Unknown command '$subcommand'. Run ./oscar-hub.sh --help for usage." ;;
esac
