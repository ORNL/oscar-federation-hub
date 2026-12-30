#!/usr/bin/env python3
"""Version parsing and breaking-change safety evaluator for OSCAR Federation Hub.

Shared by both the Hub Control Center API (console/server.py) and CLI pre-flight
checks (oscar-hub.sh upgrade) so users always get identical, conservative
compatibility guarantees before touching live containers or databases.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any


_SEMVER_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version_tuple(raw: str | None) -> tuple[int, int, int] | None:
    """Parse leading numeric version components from tags like v0.29.8, 2.11.9-alpine, 2026.8.7, 16-alpine."""
    if not raw:
        return None
    cleaned = str(raw).strip()
    if cleaned.startswith("version/"):
        cleaned = cleaned[len("version/") :]
    m = _SEMVER_RE.match(cleaned)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) is not None else 0
    patch = int(m.group(3)) if m.group(3) is not None else 0
    return (major, minor, patch)


def parse_kv_file(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _authentik_minor_distance(cur: tuple[int, int, int], tgt: tuple[int, int, int]) -> int:
    """Authentik uses CalVer YYYY.M.P with quarterly minor releases (2, 5, 8, 11)."""
    cur_months = cur[0] * 12 + cur[1]
    tgt_months = tgt[0] * 12 + tgt[1]
    return tgt_months - cur_months


def evaluate_component_change(
    component: str,
    current_raw: str,
    target_raw: str,
    *,
    live_pg_major: int | None = None,
) -> dict[str, Any]:
    """Evaluate compatibility risk for updating a single pinned Hub component."""
    comp = component.lower()
    cur_clean = (current_raw or "").strip()
    tgt_clean = (target_raw or "").strip()

    if not tgt_clean or cur_clean == tgt_clean:
        # Even if versions.env didn't change, verify live PG_VERSION matches pinned PostgreSQL major
        if comp == "postgresql" and live_pg_major is not None:
            tgt_t = parse_version_tuple(tgt_clean or cur_clean)
            if tgt_t and tgt_t[0] != live_pg_major:
                return {
                    "component": component,
                    "current": cur_clean,
                    "target": tgt_clean,
                    "status": "breaking-blocked",
                    "blocked": True,
                    "requiresBackup": True,
                    "reason": (
                        f"Live PostgreSQL data directory is major version {live_pg_major}, "
                        f"but pinned POSTGRES_VERSION targets major version {tgt_t[0]}. "
                        "Major PostgreSQL upgrades require an explicit dump/restore migration."
                    ),
                }
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean or cur_clean,
            "status": "up-to-date",
            "blocked": False,
            "requiresBackup": False,
            "reason": "Already running this pinned release.",
        }

    cur_t = parse_version_tuple(cur_clean)
    tgt_t = parse_version_tuple(tgt_clean)
    if cur_t is None or tgt_t is None:
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "caution",
            "blocked": False,
            "requiresBackup": True,
            "reason": "Non-standard version tag format; automatic pre-upgrade backup will protect rollback.",
        }

    if comp == "postgresql":
        active_major = live_pg_major if live_pg_major is not None else cur_t[0]
        if tgt_t[0] != active_major:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "breaking-blocked",
                "blocked": True,
                "requiresBackup": True,
                "reason": (
                    f"PostgreSQL major version jump ({active_major} -> {tgt_t[0]}) is blocked "
                    "to prevent data-directory corruption. Migrate via dump/restore."
                ),
            }
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "safe-patch",
            "blocked": False,
            "requiresBackup": True,
            "reason": f"In-place PostgreSQL {active_major} patch update.",
        }

    if comp == "authentik":
        if tgt_t < cur_t:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "breaking-blocked",
                "blocked": True,
                "requiresBackup": True,
                "reason": (
                    "Authentik database migrations are one-way; downgrading requires restoring "
                    "a pre-upgrade PostgreSQL backup instead of an in-place downgrade."
                ),
            }
        month_delta = _authentik_minor_distance(cur_t, tgt_t)
        if month_delta == 0:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "safe-patch",
                "blocked": False,
                "requiresBackup": True,
                "reason": f"Same Authentik minor series ({cur_t[0]}.{cur_t[1]}.x) security/bugfix patch.",
            }
        if 0 < month_delta <= 3:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "tested-minor",
                "blocked": False,
                "requiresBackup": True,
                "reason": (
                    "Next sequential Authentik minor release (one-way DB migration; "
                    "automatic pre-upgrade backup enables full rollback if healthchecks fail)."
                ),
            }
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "breaking-blocked",
            "blocked": True,
            "requiresBackup": True,
            "reason": (
                f"Authentik jump from {cur_t[0]}.{cur_t[1]} to {tgt_t[0]}.{tgt_t[1]} skips an "
                "intermediate minor release. Upgrade one minor series at a time."
            ),
        }

    if comp == "headscale":
        if tgt_t < cur_t:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "breaking-blocked",
                "blocked": True,
                "requiresBackup": True,
                "reason": "Headscale SQLite migrations are one-way; restore a backup to downgrade.",
            }
        if tgt_t[0] != cur_t[0]:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "caution",
                "blocked": False,
                "requiresBackup": True,
                "reason": "Headscale major release — verify ORNL Hub release notes and pre-upgrade backup.",
            }
        if tgt_t[1] == cur_t[1]:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "safe-patch",
                "blocked": False,
                "requiresBackup": True,
                "reason": f"Same Headscale 0.{cur_t[1]}.x patch update.",
            }
        if tgt_t[1] == cur_t[1] + 1:
            return {
                "component": component,
                "current": cur_clean,
                "target": tgt_clean,
                "status": "tested-minor",
                "blocked": False,
                "requiresBackup": True,
                "reason": "Sequential Headscale minor release (SQLite migration protected by automatic backup).",
            }
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "caution",
            "blocked": False,
            "requiresBackup": True,
            "reason": f"Multi-minor Headscale jump (0.{cur_t[1]} -> 0.{tgt_t[1]}); automatic backup and rollback enabled.",
        }

    # Tailscale, Caddy, Python, Go
    if tgt_t[0] != cur_t[0]:
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "caution",
            "blocked": False,
            "requiresBackup": True,
            "reason": f"Major release jump ({cur_t[0]}.x -> {tgt_t[0]}.x); ensure ORNL tested release compatibility.",
        }
    if tgt_t[1] == cur_t[1]:
        return {
            "component": component,
            "current": cur_clean,
            "target": tgt_clean,
            "status": "safe-patch",
            "blocked": False,
            "requiresBackup": False,
            "reason": "Same minor series security/bugfix patch.",
        }
    return {
        "component": component,
        "current": cur_clean,
        "target": tgt_clean,
        "status": "tested-minor",
        "blocked": False,
        "requiresBackup": True,
        "reason": "Minor release update validated in ORNL Hub release.",
    }


def classify_upstream_delta(component: str, pinned_raw: str, upstream_raw: str) -> dict[str, str]:
    """Classify read-only upstream advisory difference relative to the installed pin."""
    if not upstream_raw or upstream_raw.startswith("unreachable"):
        return {"level": "unknown", "label": "Check unavailable"}
    cur_t = parse_version_tuple(pinned_raw)
    up_t = parse_version_tuple(upstream_raw)
    if cur_t is None or up_t is None:
        return {"level": "unknown", "label": "Compare manually"}
    if up_t <= cur_t:
        return {"level": "up-to-date", "label": "Up to date"}

    comp = component.lower()
    if comp == "authentik":
        delta = _authentik_minor_distance(cur_t, up_t)
        if delta == 0:
            return {"level": "patch", "label": "Patch upstream"}
        if delta <= 3:
            return {"level": "minor", "label": "Minor upstream (await ORNL test)"}
        return {"level": "major", "label": "Multi-minor upstream (step upgrade)"}

    if comp == "headscale":
        if up_t[0] != cur_t[0]:
            return {"level": "major", "label": "Major upstream (breaking risk)"}
        if up_t[1] == cur_t[1]:
            return {"level": "patch", "label": "Patch upstream"}
        return {"level": "minor", "label": "Minor upstream (await ORNL test)"}

    if up_t[0] != cur_t[0]:
        return {"level": "major", "label": "Major upstream (breaking risk)"}
    if up_t[1] != cur_t[1]:
        return {"level": "minor", "label": "Minor upstream (await ORNL test)"}
    return {"level": "patch", "label": "Patch upstream"}


def evaluate_upgrade_plan(
    current_versions: dict[str, str],
    target_versions: dict[str, str],
    *,
    live_pg_major: int | None = None,
) -> dict[str, Any]:
    """Evaluate a complete versions.env upgrade plan and summarize safety/blockers."""
    mapping = [
        ("Headscale", "HEADSCALE_VERSION", "HEADSCALE_DIGEST"),
        ("Tailscale", "TAILSCALE_VERSION", "TAILSCALE_DIGEST"),
        ("Caddy", "CADDY_VERSION", "CADDY_DIGEST"),
        ("Authentik", "AUTHENTIK_VERSION", "AUTHENTIK_DIGEST"),
        ("PostgreSQL", "POSTGRES_VERSION", "POSTGRES_DIGEST"),
        ("Python", "PYTHON_VERSION", "PYTHON_DIGEST"),
        ("Go", "GOLANG_VERSION", "GOLANG_DIGEST"),
    ]
    components: list[dict[str, Any]] = []
    blockers: list[str] = []
    warnings: list[str] = []
    has_changes = False

    for label, key, digest_key in mapping:
        cur_v = current_versions.get(key, "")
        tgt_v = target_versions.get(key, cur_v)
        cur_d = current_versions.get(digest_key, "").strip()
        tgt_d = target_versions.get(digest_key, "").strip()
        result = evaluate_component_change(
            label,
            cur_v,
            tgt_v,
            live_pg_major=live_pg_major if key == "POSTGRES_VERSION" else None,
        )
        if result["status"] == "up-to-date" and tgt_d and cur_d != tgt_d:
            result = {
                "component": label,
                "current": cur_v.strip(),
                "target": (tgt_v or cur_v).strip(),
                "status": "safe-patch",
                "blocked": False,
                "requiresBackup": label.lower() in ("postgresql", "authentik", "headscale"),
                "reason": "Pinned container image digest refresh (same release tag).",
            }
        result["envKey"] = key
        if tgt_d or cur_d:
            result["digestEnvKey"] = digest_key
            result["currentDigest"] = cur_d
            result["targetDigest"] = tgt_d or cur_d
        components.append(result)
        if result["status"] != "up-to-date":
            has_changes = True
        if result["blocked"]:
            blockers.append(f"{label}: {result['reason']}")
        elif result["status"] in ("caution", "tested-minor"):
            warnings.append(f"{label}: {result['reason']}")

    return {
        "hasVersionChanges": has_changes,
        "canAutoApply": len(blockers) == 0,
        "blocked": len(blockers) > 0,
        "blockers": blockers,
        "warnings": warnings,
        "components": components,
    }


def _main(argv: list[str]) -> int:
    """CLI entrypoint used by oscar-hub.sh upgrade pre-flight checks."""
    if len(argv) < 3 or argv[1] != "preflight":
        print("Usage: compatibility.py preflight <current_versions_file> <target_versions_file> [live_pg_major]", file=sys.stderr)
        return 2
    with open(argv[2], "r", encoding="utf-8") as fh:
        cur = parse_kv_file(fh.read())
    with open(argv[3], "r", encoding="utf-8") as fh:
        tgt = parse_kv_file(fh.read())
    pg_major = int(argv[4]) if len(argv) >= 5 and argv[4].isdigit() else None
    plan = evaluate_upgrade_plan(cur, tgt, live_pg_major=pg_major)
    print(json.dumps(plan, indent=2))
    return 1 if plan["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
