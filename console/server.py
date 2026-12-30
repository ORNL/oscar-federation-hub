#!/usr/bin/env python3
"""OSCAR Federation Hub Control Center — Unprivileged Web UI & Admin API.

Runs as UID 10003 on hub_internal with read_only root filesystem, cap_drop: ALL,
and ZERO Docker socket mounts. All requests arrive exclusively through Caddy
after Authentik Forward-Auth verification and internal shared-secret validation.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hmac
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from compatibility import (
    classify_upstream_delta,
    evaluate_upgrade_plan,
    parse_kv_file,
)

SLUG_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?\Z")
USERNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?\Z")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\Z")
EXPIRATION_RE = re.compile(r"^[1-9][0-9]*(m|h|d)\Z")
BACKUP_FILE_RE = re.compile(r"^oscar-hub-backup-[0-9]{8}T[0-9]{6}Z\.tar\.gz(\.enc)?\Z")
JOB_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\Z")

RESERVED_SLUGS = frozenset(
    {
        "hub-gateway",
        "oscar-hub-gateway",
        "auth",
        "vpn",
        "portal",
        "console",
        "api",
        "www",
        "admin",
        "headscale",
        "authentik",
        "caddy",
        "sandbox",
        "academy",
        "academy-router",
        "status",
        "healthz",
        "metrics",
    }
)


class SafeUpstreamError(RuntimeError):
    """Error carrying a sanitized, user-safe message suitable for HTTP 502 responses."""


def is_reserved_slug(slug: str) -> bool:
    low = (slug or "").strip().lower()
    return low in RESERVED_SLUGS or low.endswith("-sandbox") or low.startswith("oscar-hub-")


def validate_site_slug(slug: str) -> None:
    if not SLUG_RE.match(slug):
        raise ValueError("Invalid site slug (use lowercase letters, digits, and hyphens).")
    if is_reserved_slug(slug):
        raise ValueError(f"Site slug '{slug}' is reserved and cannot be used.")


def validate_display_name(raw_name: str, fallback: str, *, max_len: int = 100) -> str:
    value = str(raw_name or "").strip() or fallback
    if len(value) > max_len:
        raise ValueError(f"Display name must be <= {max_len} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Display name cannot contain control characters or newlines.")
    return value

OSCAR_ROLE_TO_GROUP = {
    "admin": "oscar-admins",
    "operator": "oscar-operators",
    "viewer": "oscar-viewers",
}
OSCAR_GROUP_SET = set(OSCAR_ROLE_TO_GROUP.values())
# Hub Control Center administration (#users, #sites, #updates, SSO secrets) is
# restricted strictly to Authentik Hub administrators so OSCAR site admins
# (oscar-admins) can manage connected OSCAR portals without creating or editing
# Federation Hub accounts.
HUB_ADMIN_GROUPS = {"authentik Admins"}
OSCAR_ADMIN_GROUPS = {"oscar-admins", "authentik Admins"}
RECOVERY_TOKEN_HOURS = 72
RECOVERY_TOKEN_DURATION = f"hours={RECOVERY_TOKEN_HOURS}"

UPSTREAM_REPOS = [
    ("Headscale", "HEADSCALE_VERSION", "juanfont/headscale"),
    ("Tailscale", "TAILSCALE_VERSION", "tailscale/tailscale"),
    ("Caddy", "CADDY_VERSION", "caddyserver/caddy"),
    ("Authentik", "AUTHENTIK_VERSION", "goauthentik/authentik"),
]

STATIC_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
}

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "require-trusted-types-for 'script'"
)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def read_json_safe(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{secrets.token_hex(4)}"
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def parse_groups_header(raw: str) -> set[str]:
    if not raw:
        return set()
    # Authentik forward-auth joins groups strictly with '|'; never split on ',' to prevent
    # a group containing a comma from forging another group name.
    return {p.strip() for p in raw.split("|") if p.strip()}


def role_from_groups(groups: set[str]) -> str:
    if groups & OSCAR_ADMIN_GROUPS:
        return "admin"
    if "oscar-operators" in groups:
        return "operator"
    if "oscar-viewers" in groups:
        return "viewer"
    return "none"


def is_hub_admin(groups: set[str]) -> bool:
    return bool(groups & HUB_ADMIN_GROUPS)


class HubConfig:
    """Runtime configuration resolved from environment and mounted state files."""

    def __init__(self) -> None:
        self.bind = os.environ.get("HUB_CONSOLE_BIND", "0.0.0.0")
        self.port = int(os.environ.get("HUB_CONSOLE_PORT", "8090"))
        self.static_dir = Path(os.environ.get("HUB_STATIC_DIR", "/app/static"))
        self.hub_env_file = Path(os.environ.get("HUB_ENV_FILE", "/state/hub.env"))
        self.academy_file = Path(
            os.environ.get("HUB_ACADEMY_FILE", str(self.hub_env_file.parent / "academy.json"))
        )
        self.versions_file = Path(os.environ.get("HUB_VERSIONS_FILE", "/state/versions.env"))
        self.sites_dir = Path(os.environ.get("HUB_SITES_DIR", "/state/sites"))
        self.backups_dir = Path(os.environ.get("HUB_BACKUPS_DIR", "/state/backups"))
        self.console_dir = Path(os.environ.get("HUB_CONSOLE_DIR", "/state/console"))
        self.jobs_dir = self.console_dir / "jobs"
        self.queue_dir = self.console_dir / "queue"
        self.secrets_dir = Path(os.environ.get("HUB_SECRETS_DIR", "/run/hub-secrets"))
        self.authentik_api_base = os.environ.get(
            "AUTHENTIK_API_BASE", "http://authentik-server:9000/api/v3"
        ).rstrip("/")
        self.repo_slug = os.environ.get("HUB_REPO_SLUG", "ORNL/oscar-federation-hub")
        self.repo_branch = os.environ.get("HUB_REPO_BRANCH", "main")
        self._updates_lock = threading.Lock()
        self._updates_cache: dict[str, Any] | None = None
        self._updates_cache_ts: float = 0.0

    def hub_env(self) -> dict[str, str]:
        return parse_kv_file(read_text_safe(self.hub_env_file))

    def hub_domain(self) -> str:
        env_domain = os.environ.get("HUB_DOMAIN", "").strip()
        if env_domain:
            return env_domain
        return self.hub_env().get("HUB_DOMAIN", "hub.local")

    def versions(self) -> dict[str, str]:
        raw = read_text_safe(self.versions_file)
        if raw:
            return parse_kv_file(raw)
        fallback = Path("/app/versions.env")
        return parse_kv_file(read_text_safe(fallback))

    def internal_secret(self) -> str:
        val = os.environ.get("HUB_CONSOLE_INTERNAL_SECRET", "").strip()
        if val:
            return val
        return read_text_safe(self.secrets_dir / "hub-console-internal-secret.txt")

    def authentik_token(self) -> str:
        return read_text_safe(self.secrets_dir / "authentik-api-token.txt")

    def site_tunnel_secrets(self) -> dict[str, str]:
        """Read per-site tunnel shared secrets mirrored read-only by oscar-hub.sh."""
        out: dict[str, str] = {}
        per_site_dir = self.secrets_dir / "site-tunnel-secrets"
        if not per_site_dir.is_dir() or per_site_dir.is_symlink():
            return out
        for path in sorted(per_site_dir.glob("*.txt")):
            if path.is_symlink():
                continue
            slug = path.stem.lower()
            if not SLUG_RE.match(slug) or is_reserved_slug(slug):
                continue
            try:
                fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
                        continue
                    with os.fdopen(fd, "r", encoding="utf-8") as fh:
                        val = fh.read().strip()
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    continue
            except OSError:
                continue
            if val:
                out[slug] = val
        return out

    def oidc_client_secret(self) -> str:
        return read_text_safe(self.secrets_dir / "oidc-client-secret.txt")

    @staticmethod
    def _normalize_academy_nodes(data: dict[str, Any], slug: str, display: str) -> list[dict[str, Any]]:
        """Normalize legacy v1 or v2 academy.json into a bounded list of node descriptors."""
        raw_nodes = data.get("nodes")
        if isinstance(raw_nodes, list) and len(raw_nodes) > 0:
            source_nodes = [n for n in raw_nodes if isinstance(n, dict)]
        else:
            m0 = str(data.get("mode") or "tunnel").strip().lower()
            if m0 not in ("tunnel", "local-upstream"):
                m0 = "tunnel"
            n0_name = str(data.get("nodeName") or "oscar-academy").strip().lower() if m0 == "tunnel" else ""
            source_nodes = [
                {
                    "id": n0_name if n0_name else slug,
                    "displayName": display,
                    "mode": m0,
                    "nodeName": n0_name,
                    "localUpstream": str(data.get("localUpstream") or "").strip() if m0 == "local-upstream" else "",
                    "secretFile": f"{slug}.txt",
                }
            ]

        node_re = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
        sec_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.txt\Z")
        normalized: list[dict[str, Any]] = []
        for idx, n in enumerate(source_nodes):
            mode = str(n.get("mode") or "tunnel").strip().lower()
            if mode not in ("tunnel", "local-upstream"):
                mode = "tunnel"
            nid = str(n.get("id") or n.get("nodeName") or (slug if idx == 0 else f"node-{idx + 1}")).strip().lower()
            if not node_re.match(nid):
                continue
            nname = str(n.get("nodeName") or nid).strip().lower() if mode == "tunnel" else ""
            lup = str(n.get("localUpstream") or "").strip() if mode == "local-upstream" else ""
            sec_cand = str(n.get("secretFile") or (f"{slug}.txt" if idx == 0 else f"node-{nid}.txt")).strip()
            if not sec_re.match(sec_cand) or ".." in sec_cand:
                sec_cand = f"{slug}.txt" if idx == 0 else f"node-{nid}.txt"
            normalized.append(
                {
                    "id": nid,
                    "displayName": str(n.get("displayName") or nid).strip() or nid,
                    "mode": mode,
                    "nodeName": nname,
                    "localUpstream": lup,
                    "secretFile": sec_cand,
                }
            )
        return normalized

    def academy_status(self, *, include_internal_network: bool = True) -> dict[str, Any] | None:
        """Read configured Multi-Tenant OSCAR Academy metadata mirrored read-only by oscar-hub.sh."""
        if not self.academy_file.is_file() or self.academy_file.is_symlink():
            return None
        data = read_json_safe(self.academy_file, default=None)
        if not isinstance(data, dict) or not data.get("enabled"):
            return None
        slug = str(data.get("slug") or "academy").strip().lower()
        if not SLUG_RE.match(slug) or (slug != "academy" and is_reserved_slug(slug)):
            return None

        domain = self.hub_domain()
        display = str(data.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy"
        cfg_nodes = self._normalize_academy_nodes(data, slug, display)
        if not cfg_nodes:
            return None

        pooled = len(cfg_nodes) >= 2
        primary = cfg_nodes[0]
        mode = primary["mode"]
        node_name = primary["nodeName"] if mode == "tunnel" else ""
        local_upstream = primary["localUpstream"] if mode == "local-upstream" else ""
        maint_mode = bool(data.get("maintenanceMode", False))
        maint_reason = str(data.get("maintenanceReason") or "").strip()
        raw_allow = data.get("maintenanceAllowUsers") or []
        if isinstance(raw_allow, str):
            maint_allow = [u.strip() for u in raw_allow.split(",") if u.strip()]
        elif isinstance(raw_allow, list):
            maint_allow = [str(u).strip() for u in raw_allow if str(u).strip()]
        else:
            maint_allow = []
        maint_updated = str(data.get("maintenanceUpdatedAt") or "").strip()

        host_st = self.host_status()
        wg_nodes = host_st.get("wireguardNodes", [])
        wg_by_name: dict[str, dict[str, Any]] = {}
        if isinstance(wg_nodes, list):
            for node in wg_nodes:
                if not isinstance(node, dict):
                    continue
                for k in ("name", "givenName"):
                    nm = str(node.get(k) or "").strip().lower()
                    if nm:
                        wg_by_name[nm] = node

        resolved_nodes: list[dict[str, Any]] = []
        for cn in cfg_nodes:
            if cn["mode"] == "tunnel":
                peer = wg_by_name.get(cn["nodeName"], {})
                n_online = bool(peer.get("online", False))
                n_ip = str(peer.get("ipv4") or "")
                n_last = str(peer.get("lastSeen") or "")
            else:
                n_online = True
                n_ip = ""
                n_last = ""
            resolved_nodes.append(
                {
                    "id": cn["id"],
                    "displayName": cn["displayName"],
                    "mode": cn["mode"],
                    "nodeName": cn["nodeName"],
                    "localUpstream": cn["localUpstream"],
                    "online": n_online,
                    "wireguardIp": n_ip,
                    "lastSeen": n_last,
                }
            )

        online = any(n["online"] for n in resolved_nodes)
        wireguard_ip = resolved_nodes[0]["wireguardIp"] if mode == "tunnel" else ""
        last_seen = resolved_nodes[0]["lastSeen"] if mode == "tunnel" else ""

        live_payload: dict[str, Any] | None = None
        raw_live = host_st.get("academyLive")
        if isinstance(raw_live, dict):
            try:
                active_sessions = int(raw_live.get("activeSessions", -1))
                eff_max = int(raw_live.get("effectiveMaxSessions", -1))
                cfg_max = int(raw_live.get("configuredMaxSessions", eff_max))
                waiting = int(raw_live.get("waitingCount", 0))
            except (TypeError, ValueError):
                active_sessions, eff_max, cfg_max, waiting = -1, -1, -1, -1
            if active_sessions >= 0 and eff_max >= 1 and cfg_max >= 1 and waiting >= 0:
                drain_reason = "".join(
                    ch for ch in str(raw_live.get("drainReason") or "") if ord(ch) >= 32 and ord(ch) != 127
                ).strip()[:160]
                ver = "".join(
                    ch for ch in str(raw_live.get("version") or "") if ord(ch) >= 32 and ord(ch) != 127
                ).strip()[:32]
                live_payload = {
                    "activeSessions": active_sessions,
                    "effectiveMaxSessions": eff_max,
                    "configuredMaxSessions": cfg_max,
                    "waitingCount": waiting,
                    "draining": bool(raw_live.get("draining", False)),
                    "drainReason": drain_reason,
                    "orgSopConfigured": bool(raw_live.get("orgSopConfigured", False)),
                    "version": ver,
                }
                # Aggregate pool counts are zero-PII and safe for all authenticated users.
                for count_key in ("totalNodes", "healthyNodes", "openNodes", "drainingNodes"):
                    raw_cnt = raw_live.get(count_key)
                    if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt >= 0:
                        live_payload[count_key] = raw_cnt
                # L-10: Per-node breakdown is strictly Hub-Admin-only (never exposed to non-admins).
                if include_internal_network and isinstance(raw_live.get("nodes"), list):
                    sanitized_live_nodes: list[dict[str, Any]] = []
                    for ln in raw_live["nodes"]:
                        if not isinstance(ln, dict):
                            continue
                        nid = str(ln.get("id") or "").strip().lower()
                        if not nid:
                            continue
                        entry: dict[str, Any] = {
                            "id": nid,
                            "displayName": "".join(
                                ch for ch in str(ln.get("displayName") or nid) if ord(ch) >= 32 and ord(ch) != 127
                            ).strip()[:100],
                            "mode": "local-upstream" if str(ln.get("mode") or "") == "local-upstream" else "tunnel",
                            "nodeName": str(ln.get("nodeName") or "").strip().lower(),
                            "localUpstream": str(ln.get("localUpstream") or "").strip(),
                            "reachable": bool(ln.get("reachable", False)),
                        }
                        if entry["reachable"]:
                            try:
                                entry["activeSessions"] = max(0, int(ln.get("activeSessions", 0)))
                                entry["effectiveMaxSessions"] = max(1, int(ln.get("effectiveMaxSessions", 1)))
                                entry["configuredMaxSessions"] = max(
                                    1, int(ln.get("configuredMaxSessions", entry["effectiveMaxSessions"]))
                                )
                                entry["waitingCount"] = max(0, int(ln.get("waitingCount", 0)))
                            except (TypeError, ValueError):
                                entry["reachable"] = False
                            entry["draining"] = bool(ln.get("draining", False))
                            entry["drainReason"] = "".join(
                                ch for ch in str(ln.get("drainReason") or "") if ord(ch) >= 32 and ord(ch) != 127
                            ).strip()[:160]
                            entry["version"] = "".join(
                                ch for ch in str(ln.get("version") or "") if ord(ch) >= 32 and ord(ch) != 127
                            ).strip()[:32]
                        sanitized_live_nodes.append(entry)
                    if sanitized_live_nodes:
                        live_payload["nodes"] = sanitized_live_nodes

        result: dict[str, Any] = {
            "enabled": True,
            "slug": slug,
            "displayName": display,
            "hostname": f"{slug}.{domain}",
            "url": f"https://{slug}.{domain}/",
            "mode": mode,
            "pooled": pooled,
            "online": online,
            "maintenanceMode": maint_mode,
            "maintenanceReason": maint_reason,
            "maintenanceAllowUsers": maint_allow if include_internal_network else [],
            "maintenanceUpdatedAt": maint_updated,
            "nodeName": node_name if (include_internal_network and mode == "tunnel") else "",
            "wireguardIp": wireguard_ip if (include_internal_network and mode == "tunnel") else "",
            "lastSeen": last_seen if (include_internal_network and mode == "tunnel") else "",
            "localUpstream": local_upstream if (include_internal_network and mode == "local-upstream") else "",
        }
        if include_internal_network:
            result["nodes"] = resolved_nodes
        if live_payload is not None:
            result["live"] = live_payload
        return result

    def _read_academy_secret_file(self, filename: str) -> str:
        if not filename or "/" in filename or "\\" in filename or ".." in filename:
            return ""
        sec_path = self.secrets_dir / "academy-secrets" / filename
        if sec_path.is_symlink() or not sec_path.is_file():
            return ""
        try:
            fd = os.open(str(sec_path), os.O_RDONLY | os.O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
                    return ""
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    return fh.read().strip()
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                return ""
        except OSError:
            return ""

    def academy_node_secrets(self) -> dict[str, str]:
        """Read per-node OSCAR Academy shared secrets mirrored read-only for Hub Admins."""
        if not self.academy_file.is_file() or self.academy_file.is_symlink():
            return {}
        data = read_json_safe(self.academy_file, default=None)
        if not isinstance(data, dict) or not data.get("enabled"):
            return {}
        slug = str(data.get("slug") or "academy").strip().lower()
        if not SLUG_RE.match(slug) or (slug != "academy" and is_reserved_slug(slug)):
            return {}
        display = str(data.get("displayName") or "OSCAR Academy").strip() or "OSCAR Academy"
        cfg_nodes = self._normalize_academy_nodes(data, slug, display)
        out: dict[str, str] = {}
        for cn in cfg_nodes:
            val = self._read_academy_secret_file(cn["secretFile"])
            if val:
                out[cn["id"]] = val
        return out

    def academy_secret(self) -> str:
        """Read the primary per-academy shared secret mirrored read-only for Hub Admins."""
        node_secrets = self.academy_node_secrets()
        if node_secrets:
            return next(iter(node_secrets.values()))
        ac = self.academy_status(include_internal_network=True)
        if not ac:
            return ""
        return self._read_academy_secret_file(f"{ac['slug']}.txt")

    def host_status(self) -> dict[str, Any]:
        data = read_json_safe(self.console_dir / "status.json", default={})
        return data if isinstance(data, dict) else {}

    def registered_sites(self, *, include_internal_network: bool = True) -> list[dict[str, Any]]:
        domain = self.hub_domain()
        host_status = self.host_status()
        wg_nodes = host_status.get("wireguardNodes", [])
        node_by_hostname: dict[str, dict[str, Any]] = {}
        if isinstance(wg_nodes, list):
            for node in wg_nodes:
                if isinstance(node, dict):
                    name = str(node.get("name") or node.get("givenName") or "").lower()
                    if name:
                        node_by_hostname[name] = node

        sites: list[dict[str, Any]] = []
        if self.sites_dir.is_dir():
            for path in sorted(self.sites_dir.glob("*.env")):
                if path.is_symlink():
                    continue
                kv = parse_kv_file(read_text_safe(path))
                slug = kv.get("SITE_SLUG", "").strip().lower()
                if not slug or not SLUG_RE.match(slug) or is_reserved_slug(slug):
                    continue
                display = kv.get("SITE_DISPLAY_NAME") or f"OSCAR Site ({slug})"
                trusted = kv.get("WITH_TRUSTED_HEADERS", "true").lower() == "true"
                maint_mode = kv.get("MAINTENANCE_MODE", "false").lower() == "true"
                maint_reason = kv.get("MAINTENANCE_REASON", "").strip()
                maint_allow = [
                    u.strip()
                    for u in kv.get("MAINTENANCE_ALLOW_USERS", "").split(",")
                    if u.strip()
                ]
                maint_updated = kv.get("MAINTENANCE_UPDATED_AT", "").strip()
                wg_host = f"oscar-{slug}"
                peer = node_by_hostname.get(wg_host, {})
                entry: dict[str, Any] = {
                    "slug": slug,
                    "displayName": display,
                    "withTrustedHeaders": trusted,
                    "maintenanceMode": maint_mode,
                    "maintenanceReason": maint_reason,
                    "maintenanceAllowUsers": maint_allow if include_internal_network else [],
                    "maintenanceUpdatedAt": maint_updated,
                    "hostname": f"{slug}.{domain}",
                    "consoleUrl": f"https://{slug}.{domain}/",
                    "sandboxUrl": f"https://{slug}-sandbox.{domain}/",
                    "video34Url": f"https://{slug}.{domain}/video-guides/index.html#34-start-training-sandbox-and-academy",
                    "wireguardHostname": wg_host if include_internal_network else "",
                    "online": bool(peer.get("online", False)),
                    "wireguardIp": peer.get("ipv4", "") if include_internal_network else "",
                    "lastSeen": peer.get("lastSeen", "") if include_internal_network else "",
                }
                if include_internal_network:
                    entry["tunnelSecretScope"] = "per-site"
                sites.append(entry)
        return sites

    def list_backups(self) -> list[dict[str, Any]]:
        by_name: dict[str, dict[str, Any]] = {}
        # Merge host-agent-published backup metadata (lets root-only unencrypted legacy
        # backups remain visible for restore without granting hub-console read access).
        host_backups = self.host_status().get("backups", [])
        if isinstance(host_backups, list):
            for entry in host_backups:
                if not isinstance(entry, dict):
                    continue
                fname = str(entry.get("filename") or "")
                if not BACKUP_FILE_RE.match(fname):
                    continue
                encrypted = fname.endswith(".tar.gz.enc")
                by_name[fname] = {
                    "filename": fname,
                    "sizeBytes": int(entry.get("sizeBytes") or 0),
                    "createdAt": str(entry.get("createdAt") or ""),
                    "encrypted": encrypted,
                    "downloadable": encrypted,
                }
        if self.backups_dir.is_dir():
            for path in sorted(self.backups_dir.glob("oscar-hub-backup-*"), reverse=True):
                if path.is_symlink() or not path.is_file():
                    continue
                if not BACKUP_FILE_RE.match(path.name):
                    continue
                try:
                    st = path.stat()
                except OSError:
                    continue
                created = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                encrypted = path.name.endswith(".tar.gz.enc")
                by_name[path.name] = {
                    "filename": path.name,
                    "sizeBytes": st.st_size,
                    "createdAt": created,
                    "encrypted": encrypted,
                    "downloadable": encrypted,
                }
        return [by_name[k] for k in sorted(by_name.keys(), reverse=True)]

    def list_recent_jobs(self, limit: int = 12) -> list[dict[str, Any]]:
        if not self.jobs_dir.is_dir():
            return []
        jobs: list[dict[str, Any]] = []
        for path in sorted(self.jobs_dir.glob("*.result.json"), reverse=True)[:limit]:
            data = read_json_safe(path)
            if isinstance(data, dict):
                # Never expose raw site enrollment keys in the bulk recent-jobs list
                sanitized = dict(data)
                res = sanitized.get("result")
                if isinstance(res, dict) and "enrollmentKey" in res:
                    res_copy = dict(res)
                    res_copy["hasEnrollmentKey"] = bool(res_copy.pop("enrollmentKey", ""))
                    sanitized["result"] = res_copy
                jobs.append(sanitized)
        return jobs

    def enqueue_job(
        self, action: str, params: dict[str, Any], requested_by: str
    ) -> dict[str, Any]:
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        job_id = f"{ts}-{secrets.token_hex(6)}"
        now_iso = utc_now_iso()
        request_payload = {
            "jobId": job_id,
            "action": action,
            "params": params,
            "requestedBy": requested_by,
            "createdAt": now_iso,
        }
        initial_result = {
            "jobId": job_id,
            "action": action,
            "state": "queued",
            "stage": "Queued for Hub host agent",
            "progress": 5,
            "message": "Waiting for oscar-hub-agent to start...",
            "requestedBy": requested_by,
            "createdAt": now_iso,
            "updatedAt": now_iso,
            "completedAt": "",
            "log": "",
            "result": {},
        }
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.jobs_dir / f"{job_id}.result.json", initial_result)
        atomic_write_json(self.queue_dir / f"{job_id}.request.json", request_payload)
        return initial_result

    def authentik_request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        token = self.authentik_token()
        if not token:
            raise SafeUpstreamError("Authentik API token is not configured on the Hub.")
        url = f"{self.authentik_api_base}{path}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:300]
            sys.stderr.write(
                f"[hub-console] Authentik API error {method} {path} -> HTTP {exc.code}: {body!r}\n"
            )
            raise SafeUpstreamError(f"Authentik API request failed (HTTP {exc.code}).") from exc

    def _oscar_group_pks(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for group_name in OSCAR_GROUP_SET:
            res = self.authentik_request(
                "GET", f"/core/groups/?name={urllib.parse.quote(group_name)}"
            )
            results = res.get("results", []) if isinstance(res, dict) else []
            for item in results:
                if item.get("name") == group_name:
                    out[group_name] = item["pk"]
                    break
        return out

    def list_users(self, acting_username: str) -> list[dict[str, Any]]:
        users_resp = self.authentik_request("GET", "/core/users/?page_size=200")
        raw_users = users_resp.get("results", []) if isinstance(users_resp, dict) else []

        passkey_counts_by_pk: dict[int, int] = {}
        passkey_counts_by_username: dict[str, int] = {}
        passkey_names_by_pk: dict[int, list[str]] = {}
        passkey_names_by_username: dict[str, list[str]] = {}
        try:
            page = 1
            while page <= 20:
                wa_resp = self.authentik_request(
                    "GET", f"/authenticators/admin/webauthn/?page_size=500&page={page}"
                )
                results = (
                    wa_resp.get("results", [])
                    if isinstance(wa_resp, dict)
                    else (wa_resp if isinstance(wa_resp, list) else [])
                )
                for dev in results:
                    if not isinstance(dev, dict):
                        continue
                    raw_user = dev.get("user")
                    uid: int | None = None
                    dev_username = ""
                    if isinstance(raw_user, dict):
                        raw_pk = raw_user.get("pk")
                        if isinstance(raw_pk, int):
                            uid = raw_pk
                        elif isinstance(raw_pk, str) and raw_pk.isdigit():
                            uid = int(raw_pk)
                        dev_username = str(raw_user.get("username") or "").strip()
                    elif isinstance(raw_user, int):
                        uid = raw_user
                    elif isinstance(raw_user, str) and raw_user.isdigit():
                        uid = int(raw_user)
                    dev_name = str(dev.get("name") or "").strip()
                    if uid is not None:
                        passkey_counts_by_pk[uid] = passkey_counts_by_pk.get(uid, 0) + 1
                        if dev_name:
                            passkey_names_by_pk.setdefault(uid, []).append(dev_name)
                    if dev_username:
                        passkey_counts_by_username[dev_username] = (
                            passkey_counts_by_username.get(dev_username, 0) + 1
                        )
                        if dev_name:
                            passkey_names_by_username.setdefault(dev_username, []).append(dev_name)
                pagination = wa_resp.get("pagination") if isinstance(wa_resp, dict) else None
                next_page = pagination.get("next") if isinstance(pagination, dict) else 0
                if not next_page or next_page <= page:
                    break
                page = int(next_page)
        except Exception:
            pass

        users: list[dict[str, Any]] = []
        for u in raw_users:
            if u.get("type") == "service_account":
                continue
            uname = str(u.get("username") or "")
            if uname.startswith("ak-outpost-"):
                continue
            groups_obj = u.get("groups_obj") or []
            group_names = {
                str(g.get("name", "")) for g in groups_obj if isinstance(g, dict) and g.get("name")
            }
            role = "none"
            if group_names & OSCAR_ADMIN_GROUPS or u.get("is_superuser"):
                role = "admin"
            elif "oscar-operators" in group_names:
                role = "operator"
            elif "oscar-viewers" in group_names:
                role = "viewer"
            user_is_hub_admin = bool(group_names & HUB_ADMIN_GROUPS or u.get("is_superuser"))
            pk = u.get("pk")
            pk_count = passkey_counts_by_pk.get(pk, 0) if isinstance(pk, int) else 0
            uname_count = passkey_counts_by_username.get(uname, 0)
            pk_names = (
                passkey_names_by_pk.get(pk)
                if isinstance(pk, int) and pk in passkey_names_by_pk
                else passkey_names_by_username.get(uname, [])
            )
            users.append(
                {
                    "pk": pk,
                    "username": uname,
                    "name": u.get("name") or uname,
                    "email": u.get("email") or "",
                    "isActive": bool(u.get("is_active", False)),
                    "isSuperuser": bool(u.get("is_superuser", False)),
                    "isHubAdmin": user_is_hub_admin,
                    "groups": sorted(group_names),
                    "role": role,
                    "passkeyCount": max(pk_count, uname_count),
                    "passkeyNames": pk_names,
                    "lastLogin": u.get("last_login") or "",
                    "dateJoined": u.get("date_joined") or "",
                    "isSelf": uname == acting_username,
                    "isProtected": uname in ("akadmin", acting_username),
                }
            )
        users.sort(key=lambda item: (item["role"] != "admin", item["username"].lower()))
        return users

    def build_onboarding_package(
        self,
        *,
        username: str,
        display_name: str,
        email: str,
        role: str,
        recovery_url: str,
        expires_at: str,
        site_slug: str = "",
    ) -> dict[str, str]:
        domain = self.hub_domain()
        sites = self.registered_sites()
        chosen_slug = site_slug
        if not chosen_slug and sites:
            chosen_slug = sites[0]["slug"]
        video_url = (
            f"https://{chosen_slug}.{domain}/video-guides/index.html#34-start-training-sandbox-and-academy"
            if chosen_slug
            else f"https://{domain}/"
        )
        hub_url = f"https://{domain}/"
        group_name = OSCAR_ROLE_TO_GROUP.get(role, "oscar-operators")
        subject = "Your OSCAR Passkey Setup & Training Sandbox Quick-Start"
        body = (
            f"Hello {display_name},\n\n"
            f"Your OSCAR account ({username}, role group: {group_name}) is ready.\n\n"
            "Step 1 — Set up your 1-tap Passkey (single-use link, valid 72 hours):\n"
            f"  {recovery_url}\n\n"
            "Step 2 — Watch the 46-second video showing how to launch the Practice Sandbox & interactive labs:\n"
            f"  {video_url}\n\n"
            "Hub Portal (all assigned OSCAR sites):\n"
            f"  {hub_url}\n"
        )
        mailto = (
            f"mailto:{urllib.parse.quote(email)}"
            f"?subject={urllib.parse.quote(subject)}"
            f"&body={urllib.parse.quote(body)}"
        )
        return {
            "recoveryUrl": recovery_url,
            "expiresAt": expires_at,
            "videoUrl": video_url,
            "hubUrl": hub_url,
            "emailSubject": subject,
            "emailBody": body,
            "mailtoUrl": mailto,
        }

    def _normalize_public_auth_url(self, raw_link: str) -> str:
        """Rewrite internal Authentik Docker hostnames (e.g. http://authentik-server:9000/...) to public https://auth.<hub_domain>/..."""
        parsed = urllib.parse.urlsplit(raw_link.strip())
        path = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
        query = f"?{parsed.query}" if parsed.query else ""
        return f"https://auth.{self.hub_domain()}{path}{query}"

    @staticmethod
    def _is_protected_system_account(user: dict[str, Any]) -> bool:
        uname = str(user.get("username") or "").strip().lower()
        return (
            uname == "akadmin"
            or uname.startswith("ak-outpost-")
            or user.get("type") == "service_account"
        )

    def _revoke_user_sessions(self, pk: int, uname: str) -> int:
        revoked_sessions = 0
        if not uname:
            return 0
        try:
            sess = self.authentik_request(
                "GET",
                f"/core/authenticated_sessions/?user__username={urllib.parse.quote(uname)}&page_size=100",
            )
            for item in sess.get("results", []) if isinstance(sess, dict) else []:
                # Strict double-check: never revoke another user's session even if query filtering changes
                if item.get("user") != pk:
                    continue
                suuid = item.get("uuid")
                if suuid:
                    try:
                        self.authentik_request(
                            "DELETE", f"/core/authenticated_sessions/{suuid}/"
                        )
                        revoked_sessions += 1
                    except Exception:
                        pass
        except Exception:
            pass
        return revoked_sessions

    def invite_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        username = str(payload.get("username") or "").strip().lower()
        email = str(payload.get("email") or "").strip()
        display_name = validate_display_name(str(payload.get("name") or ""), username)
        role = str(payload.get("role") or "operator").strip().lower()
        site_slug = str(payload.get("siteSlug") or "").strip().lower()

        if not USERNAME_RE.match(username):
            raise ValueError("Invalid username (use lowercase letters, digits, dots, underscores, or hyphens).")
        if username == "akadmin" or username.startswith("ak-outpost-"):
            raise ValueError("Protected bootstrap and outpost accounts cannot be modified via user invite.")
        if not EMAIL_RE.match(email):
            raise ValueError("Please enter a valid email address.")
        if role not in OSCAR_ROLE_TO_GROUP:
            raise ValueError("Role must be admin, operator, or viewer.")
        if site_slug:
            validate_site_slug(site_slug)

        group_pks = self._oscar_group_pks()
        target_group_name = OSCAR_ROLE_TO_GROUP[role]
        target_pk = group_pks.get(target_group_name)
        if not target_pk:
            raise SafeUpstreamError(f"Authentik group '{target_group_name}' was not found.")
        oscar_pk_set = set(group_pks.values())

        existing = self.authentik_request(
            "GET", f"/core/users/?username={urllib.parse.quote(username)}"
        ).get("results", [])

        if existing:
            user = existing[0]
            if self._is_protected_system_account(user) or user.get("is_superuser"):
                raise ValueError("Protected superuser or service accounts cannot be modified via user invite.")
            uid = user["pk"]
            prior_groups = list(user.get("groups") or [])
            kept_groups = [g for g in prior_groups if g not in oscar_pk_set]
            kept_groups.append(target_pk)
            self.authentik_request(
                "PATCH",
                f"/core/users/{uid}/",
                {
                    "name": display_name,
                    "email": email,
                    "is_active": True,
                    "groups": kept_groups,
                },
            )
            if set(prior_groups) != set(kept_groups):
                self._revoke_user_sessions(uid, username)
            created = False
        else:
            user = self.authentik_request(
                "POST",
                "/core/users/",
                {
                    "username": username,
                    "name": display_name,
                    "email": email,
                    "is_active": True,
                    "type": "internal",
                    "groups": [target_pk],
                },
            )
            uid = user["pk"]
            created = True

        expires_at = (
            dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=RECOVERY_TOKEN_HOURS)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = self.authentik_request(
            "POST",
            f"/core/users/{uid}/recovery/",
            {"token_duration": RECOVERY_TOKEN_DURATION},
        )
        link = str(rec.get("link") or "")
        if not link:
            raise SafeUpstreamError("Authentik did not return a recovery link.")
        link = self._normalize_public_auth_url(link)

        pkg = self.build_onboarding_package(
            username=username,
            display_name=display_name,
            email=email,
            role=role,
            recovery_url=link,
            expires_at=expires_at,
            site_slug=site_slug,
        )
        pkg["created"] = created
        pkg["user"] = {
            "pk": uid,
            "username": username,
            "name": display_name,
            "email": email,
            "role": role,
        }
        return pkg

    def bulk_invite_users(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_users = payload.get("users")
        if not isinstance(raw_users, list) or not raw_users:
            raise ValueError("Provide at least one user row to invite.")
        if len(raw_users) > 100:
            raise ValueError("Bulk invite is limited to 100 users per batch.")
        default_site_slug = str(payload.get("siteSlug") or "").strip().lower()
        if default_site_slug:
            validate_site_slug(default_site_slug)

        created_count = 0
        updated_count = 0
        failed_count = 0
        results: list[dict[str, Any]] = []

        for idx, item in enumerate(raw_users, start=1):
            if not isinstance(item, dict):
                failed_count += 1
                results.append(
                    {
                        "row": idx,
                        "username": "",
                        "name": "",
                        "email": "",
                        "role": "",
                        "ok": False,
                        "created": False,
                        "error": "Row must be an object with username and email.",
                    }
                )
                continue
            row_payload = {
                "username": item.get("username", ""),
                "email": item.get("email", ""),
                "name": item.get("name", ""),
                "role": item.get("role", "operator"),
                "siteSlug": item.get("siteSlug") or default_site_slug,
            }
            username = str(row_payload["username"] or "").strip().lower()
            email = str(row_payload["email"] or "").strip()
            display_name = str(row_payload["name"] or "").strip() or username
            role = str(row_payload["role"] or "operator").strip().lower()
            try:
                pkg = self.invite_user(row_payload)
                was_created = bool(pkg.get("created", False))
                if was_created:
                    created_count += 1
                else:
                    updated_count += 1
                results.append(
                    {
                        "row": idx,
                        "username": pkg["user"]["username"],
                        "name": pkg["user"]["name"],
                        "email": pkg["user"]["email"],
                        "role": pkg["user"]["role"],
                        "ok": True,
                        "created": was_created,
                        "error": "",
                        "onboarding": pkg,
                    }
                )
            except Exception as exc:
                failed_count += 1
                results.append(
                    {
                        "row": idx,
                        "username": username,
                        "name": display_name,
                        "email": email,
                        "role": role,
                        "ok": False,
                        "created": False,
                        "error": str(exc),
                    }
                )

        return {
            "summary": {
                "total": len(raw_users),
                "created": created_count,
                "updated": updated_count,
                "failed": failed_count,
            },
            "results": results,
        }

    def create_recovery_link(self, pk: int, site_slug: str = "") -> dict[str, Any]:
        if site_slug:
            validate_site_slug(site_slug)
        user = self.authentik_request("GET", f"/core/users/{pk}/")
        if self._is_protected_system_account(user):
            raise ValueError("Cannot generate a Passkey setup link for protected bootstrap or service accounts.")
        if not user.get("is_active", False):
            raise ValueError("Cannot generate a Passkey setup link for a suspended/inactive user.")
        uname = str(user.get("username") or "")
        display_name = str(user.get("name") or uname)
        email = str(user.get("email") or "")
        groups_obj = user.get("groups_obj") or []
        group_names = {
            str(g.get("name", "")) for g in groups_obj if isinstance(g, dict) and g.get("name")
        }
        role = role_from_groups(group_names)

        expires_at = (
            dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=RECOVERY_TOKEN_HOURS)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = self.authentik_request(
            "POST",
            f"/core/users/{pk}/recovery/",
            {"token_duration": RECOVERY_TOKEN_DURATION},
        )
        link = str(rec.get("link") or "")
        if not link:
            raise SafeUpstreamError("Authentik did not return a recovery link.")
        link = self._normalize_public_auth_url(link)

        pkg = self.build_onboarding_package(
            username=uname,
            display_name=display_name,
            email=email,
            role=role,
            recovery_url=link,
            expires_at=expires_at,
            site_slug=site_slug,
        )
        pkg["user"] = {"pk": pk, "username": uname, "name": display_name, "email": email, "role": role}
        return pkg

    def update_user_role(self, pk: int, role: str, acting_username: str) -> dict[str, Any]:
        role = role.strip().lower()
        if role not in OSCAR_ROLE_TO_GROUP:
            raise ValueError("Role must be admin, operator, or viewer.")
        user = self.authentik_request("GET", f"/core/users/{pk}/")
        if self._is_protected_system_account(user):
            raise ValueError("Protected bootstrap or service accounts cannot change roles here.")
        uname = str(user.get("username") or "")
        if uname == acting_username and role != "admin":
            raise ValueError("You cannot remove your own Administrator role while signed in.")
        if uname == "akadmin" and role != "admin":
            raise ValueError("The bootstrap akadmin account must remain an Administrator.")

        group_pks = self._oscar_group_pks()
        target_pk = group_pks.get(OSCAR_ROLE_TO_GROUP[role])
        if not target_pk:
            raise SafeUpstreamError(f"Authentik group '{OSCAR_ROLE_TO_GROUP[role]}' was not found.")
        oscar_pk_set = set(group_pks.values())
        prior_groups = list(user.get("groups") or [])
        kept = [g for g in prior_groups if g not in oscar_pk_set]
        kept.append(target_pk)
        self.authentik_request("PATCH", f"/core/users/{pk}/", {"groups": kept})
        revoked_sessions = 0
        if set(prior_groups) != set(kept):
            revoked_sessions = self._revoke_user_sessions(pk, uname)
        return {"pk": pk, "username": uname, "role": role, "revokedSessions": revoked_sessions}

    def set_user_active(self, pk: int, is_active: bool, acting_username: str) -> dict[str, Any]:
        user = self.authentik_request("GET", f"/core/users/{pk}/")
        if self._is_protected_system_account(user):
            raise ValueError("Protected bootstrap or service accounts cannot be modified here.")
        uname = str(user.get("username") or "")
        if not is_active and uname in ("akadmin", acting_username):
            raise ValueError("You cannot suspend your own account or the bootstrap akadmin account.")
        self.authentik_request("PATCH", f"/core/users/{pk}/", {"is_active": bool(is_active)})
        revoked_sessions = self._revoke_user_sessions(pk, uname) if not is_active else 0
        return {
            "pk": pk,
            "username": uname,
            "isActive": bool(is_active),
            "revokedSessions": revoked_sessions,
        }

    def delete_user(self, pk: int, acting_username: str) -> dict[str, Any]:
        user = self.authentik_request("GET", f"/core/users/{pk}/")
        if self._is_protected_system_account(user):
            raise ValueError("Protected bootstrap or service accounts cannot be deleted here.")
        uname = str(user.get("username") or "")
        if uname in ("akadmin", acting_username):
            raise ValueError("You cannot delete your own account or the bootstrap akadmin account.")
        self.authentik_request("DELETE", f"/core/users/{pk}/")
        return {"pk": pk, "username": uname, "deleted": True}

    def check_updates(self, force_refresh: bool = False) -> dict[str, Any]:
        with self._updates_lock:
            now = time.time()
            if (
                not force_refresh
                and self._updates_cache is not None
                and (now - self._updates_cache_ts) < 300
            ):
                return self._updates_cache

        installed = self.versions()
        host_status = self.host_status()
        local_git = host_status.get("git", {}) if isinstance(host_status.get("git"), dict) else {}
        local_commit = str(local_git.get("commit", ""))
        live_pg_major = host_status.get("livePostgresMajor")
        if not isinstance(live_pg_major, int):
            live_pg_major = None

        def fetch_json(url: str) -> dict[str, Any]:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "oscar-federation-hub-console",
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        def fetch_text(url: str) -> str:
            req = urllib.request.Request(
                url, headers={"User-Agent": "oscar-federation-hub-console"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.read().decode("utf-8")

        remote_commit = ""
        remote_commit_date = ""
        remote_commit_msg = ""
        remote_versions: dict[str, str] = {}
        repo_error = ""
        upstream_latest: dict[str, str] = {}

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            f_commit = pool.submit(
                fetch_json,
                f"https://api.github.com/repos/{self.repo_slug}/commits/{self.repo_branch}",
            )
            f_vers = pool.submit(
                fetch_text,
                f"https://raw.githubusercontent.com/{self.repo_slug}/{self.repo_branch}/versions.env",
            )
            f_up = {
                name: pool.submit(
                    fetch_json, f"https://api.github.com/repos/{repo}/releases/latest"
                )
                for name, _, repo in UPSTREAM_REPOS
            }

            try:
                cdata = f_commit.result()
                remote_commit = str(cdata.get("sha", ""))[:12]
                commit_obj = cdata.get("commit", {}) if isinstance(cdata, dict) else {}
                remote_commit_msg = str(commit_obj.get("message", "")).splitlines()[0][:140]
                committer = commit_obj.get("committer", {}) if isinstance(commit_obj, dict) else {}
                remote_commit_date = str(committer.get("date", ""))
            except Exception as exc:
                repo_error = f"Unable to reach GitHub ({type(exc).__name__})"

            try:
                remote_versions = parse_kv_file(f_vers.result())
            except Exception:
                remote_versions = dict(installed)

            for name, fut in f_up.items():
                try:
                    upstream_latest[name] = str(fut.result().get("tag_name", "unknown"))
                except Exception as exc:
                    upstream_latest[name] = f"unreachable ({type(exc).__name__})"

        plan = evaluate_upgrade_plan(
            installed, remote_versions or installed, live_pg_major=live_pg_major
        )

        # Merge upstream advisories into component list
        components = []
        for comp in plan["components"]:
            label = comp["component"]
            up_tag = upstream_latest.get(label, "")
            if up_tag:
                advisory = classify_upstream_delta(label, comp["current"], up_tag)
            else:
                advisory = {"level": "up-to-date", "label": "Pinned by ORNL"}
            merged = dict(comp)
            merged["upstreamLatest"] = up_tag or "—"
            merged["upstreamAdvisory"] = advisory
            components.append(merged)

        tested_update_available = bool(
            remote_commit and local_commit and not remote_commit.startswith(local_commit[:7])
        ) or bool(plan["hasVersionChanges"])

        result = {
            "checkedAt": utc_now_iso(),
            "repo": self.repo_slug,
            "branch": self.repo_branch,
            "repoError": repo_error,
            "localCommit": local_commit,
            "remoteCommit": remote_commit,
            "remoteCommitDate": remote_commit_date,
            "remoteCommitMessage": remote_commit_msg,
            "testedUpdateAvailable": tested_update_available,
            "canAutoApply": plan["canAutoApply"],
            "blocked": plan["blocked"],
            "blockers": plan["blockers"],
            "warnings": plan["warnings"],
            "components": components,
        }
        with self._updates_lock:
            self._updates_cache = result
            self._updates_cache_ts = time.time()
        return result


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with bounded concurrent workers and socket timeout hygiene."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32
    max_concurrent_requests = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        bind_and_activate: bool = True,
    ) -> None:
        self._conn_sem = threading.BoundedSemaphore(self.max_concurrent_requests)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.0 503 Service Unavailable\r\n"
                    b"Connection: close\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Content-Length: 39\r\n\r\n"
                    b'{"error":"Server busy; retry shortly."}'
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def make_handler(cfg: HubConfig) -> type[BaseHTTPRequestHandler]:
    class HubConsoleHandler(BaseHTTPRequestHandler):
        # Force HTTP/1.0 + unconditional Connection: close so Caddy never reuses a
        # keep-alive socket across requests (eliminates HTTP/1.1 response queue poisoning).
        protocol_version = "HTTP/1.0"
        timeout = 15.0

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[hub-console] {self.address_string()} - {fmt % args}\n")

        def _send_security_headers(self, *, is_api: bool = False) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
            self.send_header("Content-Security-Policy", CSP_POLICY)
            if is_api:
                self.send_header("Cache-Control", "no-store")
                self.send_header("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self._send_security_headers(is_api=True)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _send_upstream_error(self, exc: Exception) -> None:
            if isinstance(exc, SafeUpstreamError):
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return
            sys.stderr.write(f"[hub-console] Upstream error ({type(exc).__name__}): {exc}\n")
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "Upstream Hub service error."})

        def _send_static(self, rel_path: str) -> None:
            raw_target = cfg.static_dir / rel_path.lstrip("/")
            if raw_target.is_symlink():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            target = raw_target.resolve()
            static_root = cfg.static_dir.resolve()
            if static_root not in target.parents and target != static_root:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            data = target.read_bytes()
            mime = STATIC_MIME.get(target.suffix.lower(), "application/octet-stream")
            self.close_connection = True
            self.send_response(HTTPStatus.OK)
            self._send_security_headers(is_api=False)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _validate_request_framing(self, *, allow_body: bool) -> int | None:
            """Validate Content-Length and reject Transfer-Encoding / smuggled bodies."""
            self.close_connection = True
            if self.headers.get_all("Transfer-Encoding"):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Transfer-Encoding is not supported."},
                )
                return None
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Duplicate Content-Length header rejected."},
                )
                return None
            length = 0
            if cl_headers:
                raw_cl = cl_headers[0].strip()
                if not re.fullmatch(r"[0-9]+", raw_cl):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Invalid Content-Length header."},
                    )
                    return None
                length = int(raw_cl)
            if not allow_body and length > 0:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Request body is not allowed for this HTTP method."},
                )
                return None
            if allow_body and length > 262_144:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"error": "Request body too large."},
                )
                return None
            return length

        def _read_json_body(self, length: int) -> dict[str, Any]:
            if length <= 0:
                return {}
            if length > 262_144:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("JSON object expected.")
            return parsed

        def _check_fetch_metadata(self, path: str) -> bool:
            if not path.startswith("/api/"):
                return True
            site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if site and site not in ("same-origin", "none"):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Cross-site API requests are blocked by Fetch Metadata policy."},
                )
                return False
            return True

        def _check_csrf(self) -> bool:
            xrw = (self.headers.get("X-Requested-With") or "").strip()
            if xrw != "oscar-hub-ui":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Missing required X-Requested-With anti-CSRF header."},
                )
                return False
            expected_origin = f"https://{cfg.hub_domain()}"
            origin = (self.headers.get("Origin") or "").strip()
            if not origin or origin != expected_origin:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Origin header missing or mismatch on state-changing request."},
                )
                return False
            return True

        def _authenticate(self) -> dict[str, Any] | None:
            expected_secret = cfg.internal_secret()
            if not expected_secret:
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "Hub console internal shared secret is not configured."},
                )
                return None
            provided = (self.headers.get("X-Hub-Internal-Secret") or "").strip()
            if not hmac.compare_digest(provided, expected_secret):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Direct access bypassing Caddy forward-auth is forbidden."},
                )
                return None
            username = (self.headers.get("X-Authentik-Username") or "").strip()
            if not username:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "Authentication required via Authentik."},
                )
                return None
            name = (self.headers.get("X-Authentik-Name") or username).strip()
            email = (self.headers.get("X-Authentik-Email") or "").strip()
            groups = parse_groups_header(self.headers.get("X-Authentik-Groups") or "")
            role = role_from_groups(groups)
            hub_admin = is_hub_admin(groups)
            if not hub_admin and role == "none":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Assigned OSCAR or Hub Administrator role group is required."},
                )
                return None
            return {
                "username": username,
                "name": name,
                "email": email,
                "groups": sorted(groups),
                "role": role,
                "isAdmin": hub_admin,
                "isHubAdmin": hub_admin,
            }

        def _require_admin(self, user: dict[str, Any]) -> bool:
            if not user.get("isAdmin"):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Hub Administrator privileges (authentik Admins) are required."},
                )
                return False
            return True

        def do_GET(self) -> None:
            if self._validate_request_framing(allow_body=False) is None:
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/healthz":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "hub-console"})
                return

            if not self._check_fetch_metadata(path):
                return

            user = self._authenticate()
            if user is None:
                return

            if path in ("/", "/index.html"):
                self._send_static("index.html")
                return
            if path in ("/app.css", "/app.js"):
                self._send_static(path.lstrip("/"))
                return

            if path == "/api/hub/overview":
                domain = cfg.hub_domain()
                host_status = cfg.host_status()
                is_admin = bool(user["isAdmin"])
                overview_payload: dict[str, Any] = {
                    "me": user,
                    "hub": {
                        "domain": domain,
                        "portalUrl": f"https://{domain}/",
                        "authUrl": f"https://auth.{domain}/if/user/",
                        "authentikAdminUrl": (
                            f"https://auth.{domain}/if/admin/" if is_admin else ""
                        ),
                        "vpnUrl": f"https://vpn.{domain}",
                    },
                    "sites": cfg.registered_sites(include_internal_network=is_admin),
                    "versions": cfg.versions() if is_admin else {},
                    "agent": {
                        "active": bool(host_status.get("agentActive", False)),
                        "updatedAt": host_status.get("updatedAt", ""),
                    },
                }
                academy = cfg.academy_status(include_internal_network=is_admin)
                if academy is not None:
                    overview_payload["academy"] = academy
                self._send_json(HTTPStatus.OK, overview_payload)
                return

            if path == "/api/hub/admin/status":
                if not self._require_admin(user):
                    return
                domain = cfg.hub_domain()
                env = cfg.hub_env()
                host_status = cfg.host_status()
                per_site_tunnel_secrets = cfg.site_tunnel_secrets()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "agentActive": bool(host_status.get("agentActive", False)),
                        "updatedAt": host_status.get("updatedAt", ""),
                        "containers": host_status.get("containers", []),
                        "wireguardNodes": host_status.get("wireguardNodes", []),
                        "resources": host_status.get("resources", {}),
                        "git": host_status.get("git", {}),
                        "livePostgresMajor": host_status.get("livePostgresMajor"),
                        "backups": cfg.list_backups(),
                        "recentJobs": cfg.list_recent_jobs(),
                        "ssoReference": {
                            "verifiedUserHeader": "X-Authentik-Username",
                            "verifiedGroupsHeader": "X-Authentik-Groups",
                            "oidcIssuerUrl": f"https://auth.{domain}/application/o/oscar-federation-sso/",
                            "oidcClientId": env.get("OIDC_CLIENT_ID", "oscar-federation-hub"),
                            "externalConsoleUrl": f"https://{domain}/",
                            "authentikAdminUrl": f"https://auth.{domain}/if/admin/",
                            "hasTunnelSecret": bool(per_site_tunnel_secrets),
                            "hasOidcSecret": bool(cfg.oidc_client_secret()),
                            "perSiteTunnelSecretCount": len(per_site_tunnel_secrets),
                        },
                    },
                )
                return

            if path == "/api/hub/admin/users":
                if not self._require_admin(user):
                    return
                try:
                    users = cfg.list_users(user["username"])
                    self._send_json(HTTPStatus.OK, {"users": users})
                except Exception as exc:
                    self._send_upstream_error(exc)
                return

            if path == "/api/hub/admin/updates":
                if not self._require_admin(user):
                    return
                force = query.get("refresh", ["0"])[0] in ("1", "true", "yes")
                try:
                    data = cfg.check_updates(force_refresh=force)
                    self._send_json(HTTPStatus.OK, data)
                except Exception as exc:
                    self._send_upstream_error(exc)
                return

            m_job = re.fullmatch(r"/api/hub/admin/jobs/([0-9A-Za-z_-]+)", path)
            if m_job:
                if not self._require_admin(user):
                    return
                job_id = m_job.group(1)
                if not JOB_ID_RE.match(job_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid job ID."})
                    return
                rpath = cfg.jobs_dir / f"{job_id}.result.json"
                if rpath.is_symlink():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found."})
                    return
                data = read_json_safe(rpath)
                if not isinstance(data, dict):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found."})
                    return
                self._send_json(HTTPStatus.OK, data)
                return

            m_dl = re.fullmatch(r"/api/hub/admin/backups/([^/]+)/download", path)
            if m_dl:
                if not self._require_admin(user):
                    return
                fname = m_dl.group(1)
                if not BACKUP_FILE_RE.match(fname):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid backup filename."})
                    return
                if not fname.endswith(".tar.gz.enc"):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "error": (
                                "Unencrypted backup archives cannot be downloaded via the web console; "
                                "create an encrypted (.tar.gz.enc) backup or retrieve via host SSH."
                            )
                        },
                    )
                    return
                raw_target = cfg.backups_dir / fname
                if raw_target.is_symlink():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Backup archive not found."})
                    return
                root = cfg.backups_dir.resolve()
                target = raw_target.resolve()
                if target.parent != root:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Backup archive not found."})
                    return
                try:
                    fd = os.open(str(raw_target), os.O_RDONLY | os.O_NOFOLLOW)
                except OSError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Backup archive not found."})
                    return
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        os.close(fd)
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Backup archive not found."})
                        return
                    size = st.st_size
                    self.close_connection = True
                    self.send_response(HTTPStatus.OK)
                    self._send_security_headers(is_api=True)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                    self.send_header("Content-Length", str(size))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    with os.fdopen(fd, "rb") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

        def do_POST(self) -> None:
            content_length = self._validate_request_framing(allow_body=True)
            if content_length is None:
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if not self._check_fetch_metadata(path):
                return
            if not self._check_csrf():
                return

            user = self._authenticate()
            if user is None or not self._require_admin(user):
                return

            try:
                body = self._read_json_body(content_length)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            try:
                if path == "/api/hub/admin/sso-secrets":
                    sec_payload: dict[str, Any] = {
                        "oidcClientSecret": cfg.oidc_client_secret(),
                        "siteTunnelSecrets": cfg.site_tunnel_secrets(),
                    }
                    ac_secret = cfg.academy_secret()
                    if ac_secret:
                        sec_payload["academySecret"] = ac_secret
                    ac_node_secrets = cfg.academy_node_secrets()
                    if ac_node_secrets:
                        sec_payload["academyNodeSecrets"] = ac_node_secrets
                    self._send_json(HTTPStatus.OK, sec_payload)
                    return

                if path == "/api/hub/admin/users/invite":
                    res = cfg.invite_user(body)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/hub/admin/users/bulk-invite":
                    res = cfg.bulk_invite_users(body)
                    self._send_json(HTTPStatus.OK, res)
                    return

                m_rec = re.fullmatch(r"/api/hub/admin/users/(\d+)/recovery-link", path)
                if m_rec:
                    res = cfg.create_recovery_link(
                        int(m_rec.group(1)), str(body.get("siteSlug") or "").strip().lower()
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                m_role = re.fullmatch(r"/api/hub/admin/users/(\d+)/role", path)
                if m_role:
                    res = cfg.update_user_role(
                        int(m_role.group(1)), str(body.get("role") or ""), user["username"]
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                m_st = re.fullmatch(r"/api/hub/admin/users/(\d+)/status", path)
                if m_st:
                    if "isActive" not in body or not isinstance(body["isActive"], bool):
                        raise ValueError("Boolean isActive field is required.")
                    res = cfg.set_user_active(
                        int(m_st.group(1)), body["isActive"], user["username"]
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/hub/admin/sites":
                    slug = str(body.get("slug") or "").strip().lower()
                    validate_site_slug(slug)
                    active_ac = cfg.academy_status(include_internal_network=True)
                    if active_ac and slug == active_ac["slug"]:
                        raise ValueError(
                            f"Site slug '{slug}' is currently reserved by OSCAR Academy."
                        )
                    display_name = validate_display_name(
                        str(body.get("displayName") or ""), f"OSCAR Site ({slug})", max_len=80
                    )
                    expire_in = str(body.get("expireIn") or "24h").strip()
                    with_trusted = bool(body.get("withTrustedHeaders", True))
                    if '"' in display_name:
                        raise ValueError("Display name cannot contain quotes.")
                    if not EXPIRATION_RE.match(expire_in):
                        raise ValueError("Invalid key expiration (examples: 12h, 24h, 7d).")
                    job = cfg.enqueue_job(
                        "add-site",
                        {
                            "slug": slug,
                            "displayName": display_name,
                            "expireIn": expire_in,
                            "withTrustedHeaders": with_trusted,
                        },
                        user["username"],
                    )
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                m_rot = re.fullmatch(r"/api/hub/admin/sites/([a-z0-9-]+)/rotate-key", path)
                if m_rot:
                    slug = m_rot.group(1)
                    expire_in = str(body.get("expireIn") or "24h").strip()
                    validate_site_slug(slug)
                    if not EXPIRATION_RE.match(expire_in):
                        raise ValueError("Invalid key expiration.")
                    sites = {s["slug"]: s for s in cfg.registered_sites()}
                    if slug not in sites:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Site not found."})
                        return
                    site = sites[slug]
                    job = cfg.enqueue_job(
                        "add-site",
                        {
                            "slug": slug,
                            "displayName": site["displayName"],
                            "expireIn": expire_in,
                            "withTrustedHeaders": site["withTrustedHeaders"],
                        },
                        user["username"],
                    )
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                m_maint = re.fullmatch(r"/api/hub/admin/sites/([a-z0-9-]+)/maintenance", path)
                if m_maint:
                    slug = m_maint.group(1)
                    if not SLUG_RE.match(slug) or is_reserved_slug(slug):
                        raise ValueError("Invalid site slug.")
                    sites = {s["slug"]: s for s in cfg.registered_sites()}
                    if slug not in sites:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Site not found."})
                        return
                    enabled = bool(body.get("enabled", False))
                    reason = str(body.get("reason") or "").replace("\r", " ").replace("\n", " ").strip()
                    if len(reason) > 160:
                        raise ValueError("Maintenance reason must be <= 160 characters.")
                    allow_raw = body.get("allowUsers", "")
                    if isinstance(allow_raw, list):
                        allow_str = ",".join(str(x).strip() for x in allow_raw if str(x).strip())
                    else:
                        allow_str = str(allow_raw or "").strip()
                    if allow_str and not re.fullmatch(r"[A-Za-z0-9._,-]+", allow_str):
                        raise ValueError("Invalid allowUsers list.")
                    job = cfg.enqueue_job(
                        "set-maintenance",
                        {
                            "slug": slug,
                            "enabled": enabled,
                            "reason": reason,
                            "allowUsers": allow_str,
                        },
                        user["username"],
                    )
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                if path == "/api/hub/admin/backups":
                    job = cfg.enqueue_job("backup", {}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                m_restore = re.fullmatch(r"/api/hub/admin/backups/([^/]+)/restore", path)
                if m_restore:
                    fname = m_restore.group(1)
                    confirm = str(body.get("confirmFilename") or "").strip()
                    if not BACKUP_FILE_RE.match(fname):
                        raise ValueError("Invalid backup filename.")
                    if confirm != fname:
                        raise ValueError("Confirmation filename does not match selected backup.")
                    raw_target = cfg.backups_dir / fname
                    known_backups = {b["filename"] for b in cfg.list_backups()}
                    if raw_target.is_symlink() or (
                        not raw_target.is_file() and fname not in known_backups
                    ):
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Backup archive not found."})
                        return
                    job = cfg.enqueue_job("restore", {"filename": fname}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                if path == "/api/hub/admin/upgrade":
                    pull_repo = bool(body.get("pullRepo", True))
                    job = cfg.enqueue_job("upgrade", {"pullRepo": pull_repo}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                if path == "/api/hub/admin/apply-acl":
                    job = cfg.enqueue_job("apply-acl", {}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                if path == "/api/hub/admin/refresh-status":
                    job = cfg.enqueue_job("refresh-status", {}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                m_clr = re.fullmatch(r"/api/hub/admin/jobs/([0-9A-Za-z_-]+)/clear-secret", path)
                if m_clr:
                    job_id = m_clr.group(1)
                    if not JOB_ID_RE.match(job_id):
                        raise ValueError("Invalid job ID.")
                    rpath = cfg.jobs_dir / f"{job_id}.result.json"
                    if not rpath.is_symlink():
                        data = read_json_safe(rpath)
                        if isinstance(data, dict) and isinstance(data.get("result"), dict):
                            data["result"].pop("enrollmentKey", None)
                            data["result"]["enrollmentKeyCleared"] = True
                            atomic_write_json(rpath, data)
                    self._send_json(HTTPStatus.OK, {"cleared": True})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_upstream_error(exc)

        def do_DELETE(self) -> None:
            if self._validate_request_framing(allow_body=False) is None:
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if not self._check_fetch_metadata(path):
                return
            if not self._check_csrf():
                return

            user = self._authenticate()
            if user is None or not self._require_admin(user):
                return

            try:
                m_user = re.fullmatch(r"/api/hub/admin/users/(\d+)", path)
                if m_user:
                    res = cfg.delete_user(int(m_user.group(1)), user["username"])
                    self._send_json(HTTPStatus.OK, res)
                    return

                m_site = re.fullmatch(r"/api/hub/admin/sites/([a-z0-9-]+)", path)
                if m_site:
                    slug = m_site.group(1)
                    validate_site_slug(slug)
                    job = cfg.enqueue_job("remove-site", {"slug": slug}, user["username"])
                    self._send_json(HTTPStatus.ACCEPTED, job)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_upstream_error(exc)

    return HubConsoleHandler


def main() -> int:
    cfg = HubConfig()
    server = BoundedThreadingHTTPServer((cfg.bind, cfg.port), make_handler(cfg))
    sys.stderr.write(
        f"[hub-console] Listening on http://{cfg.bind}:{cfg.port} for {cfg.hub_domain()}\n"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
