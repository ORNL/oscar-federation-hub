#!/usr/bin/env python3
"""Unit tests for OSCAR Federation Hub Control Center & Breaking-Change Guard."""

from __future__ import annotations

import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "console"))

import compatibility  # noqa: E402
import server  # noqa: E402


class CompatibilityGuardTests(unittest.TestCase):
    def test_safe_patch_upgrade_allowed(self) -> None:
        cur = {
            "HEADSCALE_VERSION": "v0.29.8",
            "TAILSCALE_VERSION": "v1.104.7",
            "CADDY_VERSION": "2.11.9-alpine",
            "AUTHENTIK_VERSION": "2026.8.7",
            "POSTGRES_VERSION": "16-alpine",
            "PYTHON_VERSION": "3.12-alpine",
        }
        tgt = dict(cur)
        tgt["HEADSCALE_VERSION"] = "v0.29.9"
        tgt["AUTHENTIK_VERSION"] = "2026.8.8"
        plan = compatibility.evaluate_upgrade_plan(cur, tgt, live_pg_major=16)
        self.assertTrue(plan["canAutoApply"])
        self.assertFalse(plan["blocked"])
        self.assertTrue(plan["hasVersionChanges"])

    def test_postgres_major_jump_blocked(self) -> None:
        cur = {"POSTGRES_VERSION": "16-alpine"}
        tgt = {"POSTGRES_VERSION": "17-alpine"}
        plan = compatibility.evaluate_upgrade_plan(cur, tgt, live_pg_major=16)
        self.assertTrue(plan["blocked"])
        self.assertFalse(plan["canAutoApply"])
        self.assertTrue(any("PostgreSQL" in b for b in plan["blockers"]))

    def test_authentik_sequential_minor_allowed_with_backup_note(self) -> None:
        # Quarterly 2026+ cadence (e.g., 2026.8.7 -> 2026.11.1, 2026.11.1 -> 2027.2.0)
        for cur_v, tgt_v in (("2026.8.7", "2026.11.1"), ("2026.11.1", "2027.2.0"), ("2026.8.7", "2026.10.1")):
            plan = compatibility.evaluate_upgrade_plan({"AUTHENTIK_VERSION": cur_v}, {"AUTHENTIK_VERSION": tgt_v})
            self.assertFalse(plan["blocked"], f"Expected {cur_v} -> {tgt_v} to be allowed")
            self.assertEqual(plan["components"][3]["status"], "tested-minor")
            self.assertTrue(any("Authentik" in w for w in plan["warnings"]))

    def test_authentik_skipped_minor_blocked(self) -> None:
        for cur_v, tgt_v in (("2026.8.7", "2026.12.0"), ("2026.8.7", "2027.2.0"), ("2026.5.10", "2026.11.1")):
            plan = compatibility.evaluate_upgrade_plan({"AUTHENTIK_VERSION": cur_v}, {"AUTHENTIK_VERSION": tgt_v})
            self.assertTrue(plan["blocked"], f"Expected {cur_v} -> {tgt_v} to be blocked")
            self.assertTrue(any("skips an intermediate minor release" in b for b in plan["blockers"]))

    def test_authentik_downgrade_blocked(self) -> None:
        cur = {"AUTHENTIK_VERSION": "2026.11.1"}
        tgt = {"AUTHENTIK_VERSION": "2026.8.7"}
        plan = compatibility.evaluate_upgrade_plan(cur, tgt)
        self.assertTrue(plan["blocked"])

    def test_upstream_advisory_classifier(self) -> None:
        self.assertEqual(
            compatibility.classify_upstream_delta("Headscale", "v0.29.9", "v0.29.9")["level"],
            "up-to-date",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Caddy", "2.11.9-alpine", "v2.11.10")["level"],
            "patch",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Authentik", "2026.8.7", "version/2026.11.1")["level"],
            "minor",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Authentik", "2026.11.1", "version/2027.2.0")["level"],
            "minor",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Authentik", "2026.8.7", "version/2027.2.0")["level"],
            "major",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Authentik", "2026.8.7", "version/2026.12.0")["level"],
            "major",
        )

    def test_compose_sets_authentik_base_url_for_2026_11_bootstrap(self) -> None:
        compose_text = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        # Both authentik-server and authentik-worker must pass AUTHENTIK_WEB__BASE_URL
        matches = re.findall(r"^\s+AUTHENTIK_WEB__BASE_URL:\s+", compose_text, flags=re.MULTILINE)
        self.assertEqual(len(matches), 2)

    def test_versions_env_has_clean_versions_and_valid_separate_digests(self) -> None:
        kv = compatibility.parse_kv_file((REPO_ROOT / "versions.env").read_text(encoding="utf-8"))
        for prefix in ("HEADSCALE", "TAILSCALE", "CADDY", "AUTHENTIK", "POSTGRES", "PYTHON", "GOLANG"):
            ver = kv.get(f"{prefix}_VERSION", "")
            dig = kv.get(f"{prefix}_DIGEST", "")
            self.assertTrue(ver, f"Missing {prefix}_VERSION")
            self.assertNotIn("@sha256:", ver, f"{prefix}_VERSION must stay clean without @sha256:")
            self.assertRegex(dig, r"^sha256:[0-9a-f]{64}$", f"Invalid {prefix}_DIGEST: {dig}")

    def test_digest_only_refresh_detected_as_safe_patch(self) -> None:
        cur = {
            "POSTGRES_VERSION": "16-alpine",
            "POSTGRES_DIGEST": "sha256:" + "a" * 64,
            "PYTHON_VERSION": "3.12-alpine",
            "PYTHON_DIGEST": "sha256:" + "b" * 64,
        }
        tgt = dict(cur)
        tgt["POSTGRES_DIGEST"] = "sha256:" + "c" * 64
        plan = compatibility.evaluate_upgrade_plan(cur, tgt, live_pg_major=16)
        self.assertFalse(plan["blocked"])
        self.assertTrue(plan["hasVersionChanges"])
        pg_comp = next(c for c in plan["components"] if c["envKey"] == "POSTGRES_VERSION")
        self.assertEqual(pg_comp["status"], "safe-patch")
        self.assertTrue(pg_comp["requiresBackup"])

    def test_golang_digest_tracked_in_compatibility_plan(self) -> None:
        cur = {
            "GOLANG_VERSION": "1.27-alpine",
            "GOLANG_DIGEST": "sha256:" + "a" * 64,
        }
        tgt = {
            "GOLANG_VERSION": "1.27-alpine",
            "GOLANG_DIGEST": "sha256:" + "b" * 64,
        }
        plan = compatibility.evaluate_upgrade_plan(cur, tgt)
        self.assertFalse(plan["blocked"])
        self.assertTrue(plan["hasVersionChanges"])
        go_comp = next(c for c in plan["components"] if c["envKey"] == "GOLANG_VERSION")
        self.assertEqual(go_comp["status"], "safe-patch")
        self.assertEqual(go_comp["digestEnvKey"], "GOLANG_DIGEST")
        self.assertFalse(go_comp["requiresBackup"])


class HubConsoleServerSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.meta_dir = root / "meta"
        self.sites_dir = self.meta_dir / "sites"
        self.backups_dir = root / "backups"
        self.console_dir = root / "console"
        self.secrets_dir = root / "secrets"
        for d in (self.sites_dir, self.backups_dir, self.console_dir / "jobs", self.secrets_dir):
            d.mkdir(parents=True, exist_ok=True)

        (self.meta_dir / "hub.env").write_text(
            "HUB_DOMAIN=hub.example.org\nOIDC_CLIENT_ID=oscar-federation-hub\n", encoding="utf-8"
        )
        (self.sites_dir / "north-gate.env").write_text(
            "SITE_SLUG=north-gate\nSITE_DISPLAY_NAME=North Gate Portal\nWITH_TRUSTED_HEADERS=true\n",
            encoding="utf-8",
        )
        (self.secrets_dir / "hub-console-internal-secret.txt").write_text("topsecret-internal-key\n", encoding="utf-8")
        (self.secrets_dir / "oscar-tunnel-shared-secret.txt").write_text("tunnel-secret-value\n", encoding="utf-8")
        (self.secrets_dir / "oidc-client-secret.txt").write_text("oidc-secret-value\n", encoding="utf-8")
        (self.secrets_dir / "authentik-api-token.txt").write_text("ak-token-value\n", encoding="utf-8")
        (self.secrets_dir / "site-tunnel-secrets").mkdir(parents=True, exist_ok=True)
        (self.secrets_dir / "site-tunnel-secrets" / "north-gate.txt").write_text(
            "per-site-north-gate-secret\n", encoding="utf-8"
        )
        (self.backups_dir / "oscar-hub-backup-20261129T120000Z.tar.gz.enc").write_bytes(b"fake-enc-tgz")
        (self.backups_dir / "oscar-hub-backup-20261128T120000Z.tar.gz").write_bytes(b"fake-plain-tgz")
        (self.console_dir / "status.json").write_text(
            json.dumps(
                {
                    "agentActive": True,
                    "updatedAt": "2026-11-29T12:00:00Z",
                    "wireguardNodes": [
                        {"name": "oscar-north-gate", "online": True, "ipv4": "100.64.0.5"}
                    ],
                    "containers": [{"service": "caddy", "state": "running", "health": "healthy"}],
                }
            ),
            encoding="utf-8",
        )

        self._env_backup = dict(os.environ)
        os.environ.update(
            {
                "HUB_DOMAIN": "hub.example.org",
                "HUB_STATIC_DIR": str(REPO_ROOT / "console" / "static"),
                "HUB_ENV_FILE": str(self.meta_dir / "hub.env"),
                "HUB_VERSIONS_FILE": str(REPO_ROOT / "versions.env"),
                "HUB_SITES_DIR": str(self.sites_dir),
                "HUB_BACKUPS_DIR": str(self.backups_dir),
                "HUB_CONSOLE_DIR": str(self.console_dir),
                "HUB_SECRETS_DIR": str(self.secrets_dir),
                "HUB_CONSOLE_INTERNAL_SECRET": "topsecret-internal-key",
            }
        )
        self.cfg = server.HubConfig()
        self.httpd = server.BoundedThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(self.cfg))
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.clear()
        os.environ.update(self._env_backup)
        self._tmp.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: dict | None = None,
    ) -> tuple[int, dict, dict[str, str]]:
        hdrs = {
            "X-Hub-Internal-Secret": "topsecret-internal-key",
            "X-Authentik-Username": "admin1",
            "X-Authentik-Name": "Hub Admin",
            "X-Authentik-Groups": "authentik Admins|oscar-admins",
            "Sec-Fetch-Site": "same-origin",
        }
        if method in ("POST", "DELETE", "PATCH"):
            hdrs["X-Requested-With"] = "oscar-hub-ui"
            hdrs["Origin"] = "https://hub.example.org"
        if headers:
            hdrs.update(headers)
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                parsed = json.loads(raw.decode("utf-8")) if "json" in ctype else {"raw": raw}
                return resp.status, parsed, dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = {"raw": raw}
            return exc.code, parsed, dict(exc.headers.items())

    def test_bypass_without_internal_secret_blocked(self) -> None:
        code, _, _ = self._req("GET", "/api/hub/overview", headers={"X-Hub-Internal-Secret": "wrong"})
        self.assertEqual(code, 403)

    def test_cross_site_fetch_metadata_blocked(self) -> None:
        code, _, hdrs = self._req("GET", "/api/hub/overview", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)
        self.assertIn("Sec-Fetch-Site", hdrs.get("Vary", ""))

    def test_non_admin_isolated_from_admin_endpoints(self) -> None:
        op_headers = {"X-Authentik-Username": "op1", "X-Authentik-Groups": "oscar-operators"}
        code, data, _ = self._req("GET", "/api/hub/overview", headers=op_headers)
        self.assertEqual(code, 200)
        self.assertFalse(data["me"]["isAdmin"])
        self.assertEqual(data["sites"][0]["online"], True)
        # L-10: Internal WireGuard IP and exact component version pins are withheld from non-Hub-Admins
        self.assertEqual(data["sites"][0]["wireguardIp"], "")
        self.assertEqual(data["versions"], {})

        # Hub Admin still sees WireGuard IP and pinned versions
        adm_code, adm_data, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(adm_code, 200)
        self.assertEqual(adm_data["sites"][0]["wireguardIp"], "100.64.0.5")
        self.assertIn("HEADSCALE_VERSION", adm_data["versions"])

        for admin_path in (
            "/api/hub/admin/status",
            "/api/hub/admin/users",
            "/api/hub/admin/backups/oscar-hub-backup-20261129T120000Z.tar.gz.enc/download",
        ):
            c, _, _ = self._req("GET", admin_path, headers=op_headers)
            self.assertEqual(c, 403, f"Expected 403 on {admin_path} for operator")

        c, _, hdrs = self._req("POST", "/api/hub/admin/sso-secrets", headers=op_headers, body={})
        self.assertEqual(c, 403)
        self.assertEqual(hdrs.get("Connection"), "close")

    def test_oscar_site_admin_cannot_access_hub_admin_or_create_accounts(self) -> None:
        site_admin_headers = {
            "X-Authentik-Username": "drewbotts",
            "X-Authentik-Groups": "oscar-admins",
        }
        code, data, _ = self._req("GET", "/api/hub/overview", headers=site_admin_headers)
        self.assertEqual(code, 200)
        self.assertEqual(data["me"]["role"], "admin")
        self.assertFalse(data["me"]["isAdmin"])
        self.assertFalse(data["me"]["isHubAdmin"])
        self.assertEqual(data["hub"]["authentikAdminUrl"], "")
        self.assertEqual(data["sites"][0]["slug"], "north-gate")

        for admin_get in (
            "/api/hub/admin/status",
            "/api/hub/admin/users",
            "/api/hub/admin/updates",
            "/api/hub/admin/backups/oscar-hub-backup-20261129T120000Z.tar.gz/download",
        ):
            c, err, _ = self._req("GET", admin_get, headers=site_admin_headers)
            self.assertEqual(c, 403, f"Expected 403 on GET {admin_get} for oscar-admins only")
            self.assertIn("authentik Admins", err.get("error", ""))

        for admin_post, payload in (
            (
                "/api/hub/admin/users/invite",
                {"username": "extra", "email": "extra@example.org", "role": "operator"},
            ),
            (
                "/api/hub/admin/users/bulk-invite",
                {"users": [{"username": "extra", "email": "extra@example.org", "role": "operator"}]},
            ),
            ("/api/hub/admin/users/20/recovery-link", {}),
            ("/api/hub/admin/users/20/role", {"role": "admin"}),
            ("/api/hub/admin/users/20/status", {"isActive": False}),
            ("/api/hub/admin/sites", {"slug": "rogue-site", "displayName": "Rogue"}),
            ("/api/hub/admin/sso-secrets", {}),
            ("/api/hub/admin/backups", {}),
            ("/api/hub/admin/upgrade", {"pullRepo": False}),
        ):
            c, _, _ = self._req("POST", admin_post, headers=site_admin_headers, body=payload)
            self.assertEqual(c, 403, f"Expected 403 on POST {admin_post} for oscar-admins only")

        del_code, _, _ = self._req("DELETE", "/api/hub/admin/users/20", headers=site_admin_headers)
        self.assertEqual(del_code, 403)

    def test_csrf_missing_header_or_origin_mismatch_blocked(self) -> None:
        code, _, _ = self._req(
            "POST", "/api/hub/admin/backups", headers={"X-Requested-With": ""}, body={}
        )
        self.assertEqual(code, 403)
        code, _, _ = self._req(
            "POST", "/api/hub/admin/backups", headers={"Origin": "https://evil.example"}, body={}
        )
        self.assertEqual(code, 403)

    def test_admin_can_queue_site_and_download_backup_safely(self) -> None:
        code, job, _ = self._req(
            "POST",
            "/api/hub/admin/sites",
            body={"slug": "east-gate", "displayName": "East Gate", "expireIn": "24h"},
        )
        self.assertEqual(code, 202)
        self.assertTrue((self.console_dir / "queue" / f"{job['jobId']}.request.json").is_file())
        self.assertEqual(
            self.cfg._normalize_public_auth_url(
                "http://authentik-server:9000/if/flow/oscar-passkey-onboarding/?flow_token=abc"
            ),
            "https://auth.hub.example.org/if/flow/oscar-passkey-onboarding/?flow_token=abc",
        )

        # Invalid slug rejected
        bad_code, _, _ = self._req(
            "POST", "/api/hub/admin/sites", body={"slug": "../etc/passwd", "displayName": "Bad"}
        )
        self.assertEqual(bad_code, 400)

        # Path traversal on backup download rejected
        trav_code, _, _ = self._req("GET", "/api/hub/admin/backups/..%2Fhub.env/download")
        self.assertEqual(trav_code, 400)

        # Encrypted backup download succeeds
        dl_code, dl_data, dl_hdrs = self._req(
            "GET", "/api/hub/admin/backups/oscar-hub-backup-20261129T120000Z.tar.gz.enc/download"
        )
        self.assertEqual(dl_code, 200)
        self.assertEqual(dl_data["raw"], b"fake-enc-tgz")
        self.assertEqual(dl_hdrs.get("Connection"), "close")

        # Unencrypted backup archive download is blocked (H-13)
        plain_code, _, _ = self._req(
            "GET", "/api/hub/admin/backups/oscar-hub-backup-20261128T120000Z.tar.gz/download"
        )
        self.assertEqual(plain_code, 403)

    def test_html_served_with_strict_csp_and_no_inline_scripts(self) -> None:
        code, data, hdrs = self._req("GET", "/")
        self.assertEqual(code, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("require-trusted-types-for 'script'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        html = data["raw"].decode("utf-8")
        self.assertNotIn("onclick=", html.lower())

    def test_suspend_only_revokes_target_user_sessions(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_ak(method: str, path: str, payload=None):
            calls.append((method, path))
            if method == "GET" and path == "/core/users/20/":
                return {"pk": 20, "username": "j.rivera"}
            if method == "PATCH" and path == "/core/users/20/":
                return {"pk": 20, "is_active": False}
            if method == "GET" and path.startswith("/core/authenticated_sessions/"):
                self.assertIn("user__username=j.rivera", path)
                return {
                    "results": [
                        {"uuid": "sess-target", "user": 20},
                        {"uuid": "sess-other-admin", "user": 1},
                    ]
                }
            if method == "DELETE":
                return {}
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak  # type: ignore[method-assign]
        res = self.cfg.set_user_active(20, False, "akadmin")
        self.assertEqual(res["revokedSessions"], 1)
        self.assertIn(("DELETE", "/core/authenticated_sessions/sess-target/"), calls)
        self.assertNotIn(("DELETE", "/core/authenticated_sessions/sess-other-admin/"), calls)

    def test_list_users_counts_nested_and_integer_webauthn_devices(self) -> None:
        def fake_ak(method: str, path: str, payload=None):
            if path.startswith("/core/users/"):
                return {
                    "results": [
                        {
                            "pk": 5,
                            "username": "tyroneharris",
                            "name": "Tyrone Harris",
                            "email": "tyrone@example.org",
                            "is_active": True,
                            "is_superuser": True,
                            "groups_obj": [{"name": "oscar-admins"}],
                        },
                        {
                            "pk": 7,
                            "username": "op1",
                            "name": "Operator One",
                            "email": "op1@example.org",
                            "is_active": True,
                            "is_superuser": False,
                            "groups_obj": [{"name": "oscar-operators"}],
                        },
                        {
                            "pk": 8,
                            "username": "viewer1",
                            "name": "Viewer One",
                            "email": "v1@example.org",
                            "is_active": True,
                            "is_superuser": False,
                            "groups_obj": [{"name": "oscar-viewers"}],
                        },
                    ]
                }
            if path.startswith("/authenticators/admin/webauthn/"):
                return {
                    "pagination": {"next": 0},
                    "results": [
                        {
                            "pk": 1,
                            "name": "Google Password Manager",
                            "user": {"pk": 5, "username": "tyroneharris"},
                        },
                        {
                            "pk": 2,
                            "name": "YubiKey 5",
                            "user": 5,
                        },
                        {
                            "pk": 3,
                            "name": "Touch ID",
                            "user": {"pk": 7, "username": "op1"},
                        },
                    ],
                }
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak  # type: ignore[method-assign]
        users = {u["username"]: u for u in self.cfg.list_users("tyroneharris")}
        self.assertEqual(users["tyroneharris"]["passkeyCount"], 2)
        self.assertTrue(users["tyroneharris"]["isHubAdmin"])
        self.assertEqual(
            users["tyroneharris"]["passkeyNames"], ["Google Password Manager", "YubiKey 5"]
        )
        self.assertEqual(users["op1"]["passkeyCount"], 1)
        self.assertFalse(users["op1"]["isHubAdmin"])
        self.assertEqual(users["op1"]["passkeyNames"], ["Touch ID"])
        self.assertEqual(users["viewer1"]["passkeyCount"], 0)
        self.assertEqual(users["viewer1"]["passkeyNames"], [])

    def test_bulk_invite_users_partial_success_cap_and_non_admin_isolation(self) -> None:
        # Non-admin must be blocked with 403
        code, _, _ = self._req(
            "POST",
            "/api/hub/admin/users/bulk-invite",
            headers={"X-Authentik-Username": "op1", "X-Authentik-Groups": "oscar-operators"},
            body={"users": [{"username": "a.user", "email": "a@example.org", "role": "viewer"}]},
        )
        self.assertEqual(code, 403)

        # > 100 users cap must fail closed with 400
        too_many = [
            {"username": f"user{i}", "email": f"u{i}@example.org", "role": "viewer"}
            for i in range(101)
        ]
        code, data, _ = self._req(
            "POST",
            "/api/hub/admin/users/bulk-invite",
            body={"users": too_many},
        )
        self.assertEqual(code, 400)
        self.assertIn("100", data["error"])

        # Partial success: 1 created, 1 updated, 1 invalid email isolated cleanly
        def fake_ak(method: str, path: str, payload=None):
            if method == "GET" and path.startswith("/core/groups/"):
                if "oscar-admins" in path:
                    return {"results": [{"pk": "g-admin", "name": "oscar-admins"}]}
                if "oscar-operators" in path:
                    return {"results": [{"pk": "g-op", "name": "oscar-operators"}]}
                if "oscar-viewers" in path:
                    return {"results": [{"pk": "g-view", "name": "oscar-viewers"}]}
            if method == "GET" and path == "/core/users/?username=j.rivera":
                return {"results": []}
            if method == "POST" and path == "/core/users/":
                return {"pk": 101}
            if method == "GET" and path == "/core/users/?username=a.patel":
                return {"results": [{"pk": 102, "groups": ["g-op"]}]}
            if method == "PATCH" and path == "/core/users/102/":
                return {"pk": 102}
            if method == "POST" and path.endswith("/recovery/"):
                self.assertEqual(payload, {"token_duration": "hours=72"})
                return {"link": "http://authentik-server:9000/recovery/use-token/tok-123/"}
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak  # type: ignore[method-assign]
        code, data, _ = self._req(
            "POST",
            "/api/hub/admin/users/bulk-invite",
            body={
                "siteSlug": "north-gate",
                "users": [
                    {"username": "j.rivera", "email": "j.rivera@example.org", "name": "Jordan Rivera", "role": "operator"},
                    {"username": "a.patel", "email": "a.patel@example.org", "name": "Asha Patel", "role": "viewer"},
                    {"username": "bad.row", "email": "not-an-email", "name": "Bad Row", "role": "operator"},
                ],
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(data["summary"], {"total": 3, "created": 1, "updated": 1, "failed": 1})
        by_u = {r["username"]: r for r in data["results"]}
        self.assertTrue(by_u["j.rivera"]["ok"])
        self.assertTrue(by_u["j.rivera"]["created"])
        self.assertTrue(by_u["j.rivera"]["onboarding"]["recoveryUrl"].startswith("https://auth.hub.example.org/"))
        self.assertTrue(by_u["a.patel"]["ok"])
        self.assertFalse(by_u["a.patel"]["created"])
        self.assertFalse(by_u["bad.row"]["ok"])
        self.assertIn("email", by_u["bad.row"]["error"].lower())

    def test_recovery_link_sends_authentik_token_duration_for_invite_and_refresh(self) -> None:
        recovery_payloads: list[tuple[str, dict]] = []

        def fake_ak(method: str, path: str, payload=None):
            if method == "GET" and path.startswith("/core/groups/"):
                if "oscar-admins" in path:
                    return {"results": [{"pk": "g-admin", "name": "oscar-admins"}]}
                if "oscar-operators" in path:
                    return {"results": [{"pk": "g-op", "name": "oscar-operators"}]}
                if "oscar-viewers" in path:
                    return {"results": [{"pk": "g-view", "name": "oscar-viewers"}]}
            if method == "GET" and path == "/core/users/?username=k.stricklin":
                return {"results": []}
            if method == "POST" and path == "/core/users/":
                return {"pk": 30}
            if method == "GET" and path == "/core/users/30/":
                return {
                    "pk": 30,
                    "username": "k.stricklin",
                    "name": "Kalyn Stricklin",
                    "email": "k.stricklin@example.org",
                    "is_active": True,
                    "groups_obj": [{"name": "oscar-admins"}],
                }
            if method == "POST" and path == "/core/users/30/recovery/":
                recovery_payloads.append((path, dict(payload or {})))
                return {
                    "link": "http://authentik-server:9000/if/flow/oscar-passkey-onboarding/?flow_token=tok-72h"
                }
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak  # type: ignore[method-assign]
        inv_code, inv_data, _ = self._req(
            "POST",
            "/api/hub/admin/users/invite",
            body={
                "username": "k.stricklin",
                "email": "k.stricklin@example.org",
                "name": "Kalyn Stricklin",
                "role": "admin",
            },
        )
        self.assertEqual(inv_code, 200)
        self.assertEqual(
            inv_data["recoveryUrl"],
            "https://auth.hub.example.org/if/flow/oscar-passkey-onboarding/?flow_token=tok-72h",
        )

        ref_code, ref_data, _ = self._req(
            "POST",
            "/api/hub/admin/users/30/recovery-link",
            body={},
        )
        self.assertEqual(ref_code, 200)
        self.assertEqual(
            ref_data["recoveryUrl"],
            "https://auth.hub.example.org/if/flow/oscar-passkey-onboarding/?flow_token=tok-72h",
        )

        self.assertEqual(
            recovery_payloads,
            [
                ("/core/users/30/recovery/", {"token_duration": "hours=72"}),
                ("/core/users/30/recovery/", {"token_duration": "hours=72"}),
            ],
        )

    def _raw_http(self, raw_bytes: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(raw_bytes)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)

    def test_c9_fail_closed_empty_internal_secret_and_smuggling_blocked(self) -> None:
        # 1. Fail closed (503) if HUB_CONSOLE_INTERNAL_SECRET is empty in both env and file
        os.environ["HUB_CONSOLE_INTERNAL_SECRET"] = ""
        (self.secrets_dir / "hub-console-internal-secret.txt").unlink()
        code, data, hdrs = self._req("GET", "/api/hub/overview")
        self.assertEqual(code, 503)
        self.assertIn("not configured", data.get("error", "").lower())
        self.assertEqual(hdrs.get("Connection"), "close")

        # Restore secret for framing tests
        os.environ["HUB_CONSOLE_INTERNAL_SECRET"] = "topsecret-internal-key"

        # 2. Normal 200 uses HTTP/1.0 + Connection: close so pipelined smuggled requests never share a socket
        resp = self._raw_http(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        self.assertTrue(resp.startswith(b"HTTP/1.0 200"))
        self.assertIn(b"Connection: close\r\n", resp)
        self.assertEqual(resp.count(b"HTTP/1."), 1)

        # 3. GET with non-zero Content-Length rejected with 400 (even on /healthz)
        resp_get_body = self._raw_http(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello"
        )
        self.assertTrue(resp_get_body.startswith(b"HTTP/1.0 400"))

        # 4. Transfer-Encoding rejected with 400
        resp_te = self._raw_http(
            b"POST /api/hub/admin/backups HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        self.assertTrue(resp_te.startswith(b"HTTP/1.0 400"))

        # 5. Duplicate Content-Length rejected with 400
        resp_dup = self._raw_http(
            b"POST /api/hub/admin/backups HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
        )
        self.assertTrue(resp_dup.startswith(b"HTTP/1.0 400"))

        # 6. DELETE with body rejected with 400
        resp_del_body = self._raw_http(
            b"DELETE /api/hub/admin/sites/north-gate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}"
        )
        self.assertTrue(resp_del_body.startswith(b"HTTP/1.0 400"))

        # 7. Oversized POST Content-Length rejected with 413
        resp_big = self._raw_http(
            b"POST /api/hub/admin/backups HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500000\r\n\r\n"
        )
        self.assertTrue(resp_big.startswith(b"HTTP/1.0 413"))

    def test_h13_compose_network_segmentation_and_backup_symlink_rejection(self) -> None:
        # Symlink in backups_dir rejected BEFORE resolve (L-9)
        sym = self.backups_dir / "oscar-hub-backup-20261129T130000Z.tar.gz.enc"
        sym.symlink_to(self.meta_dir / "hub.env")
        c_sym, _, _ = self._req("GET", f"/api/hub/admin/backups/{sym.name}/download")
        self.assertEqual(c_sym, 404)

        # Verify compose.yaml network segmentation & hardening invariants
        compose_txt = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertNotIn("hub_internal", compose_txt)
        for net in ("caddy_edge_net", "authentik_db_net", "console_net", "headscale_net", "tunnel_net"):
            self.assertIn(f"{net}:", compose_txt)
        self.assertIn("internal: true", compose_txt)
        self.assertIn("${HUB_CONSOLE_INTERNAL_SECRET:?HUB_CONSOLE_INTERNAL_SECRET required}", compose_txt)
        self.assertIn('--auth-key="file:/run/secrets/hub_tailscale_auth_key"', compose_txt)
        self.assertIn("site-secrets:/etc/caddy/site-secrets:ro", compose_txt)

    def test_h14_h15_caddy_templates_cors_path_and_outpost_hardening(self) -> None:
        caddyfile = (REPO_ROOT / "templates" / "Caddyfile.tmpl").read_text(encoding="utf-8")
        site_tmpl = (REPO_ROOT / "templates" / "caddy-site.caddy.tmpl").read_text(encoding="utf-8")

        # M-14: no private_ranges proxy trust, block external /outpost.goauthentik.io/auth/*
        self.assertNotIn("trusted_proxies private_ranges", caddyfile)
        self.assertIn("handle /outpost.goauthentik.io/auth/*", caddyfile)
        self.assertIn("oscar_reject_unsafe_paths", caddyfile)
        self.assertIn("defer", caddyfile)
        self.assertIn('?Permissions-Policy', caddyfile)

        # H-14: zero Access-Control-Allow-Credentials "true" anywhere in site template
        self.assertNotIn('Access-Control-Allow-Credentials "true"', site_tmpl)
        self.assertIn("-Access-Control-Allow-Credentials", site_tmpl)
        self.assertIn("header_down -Access-Control-Allow-Origin", site_tmpl)
        self.assertIn("header_down -Access-Control-Allow-Credentials", site_tmpl)
        self.assertIn("[a-z0-9-]+-sandbox", site_tmpl)

        # H-15: reject unsafe paths before bearer matcher, require >=16 char oscar_fed_ token, strip Cookie
        self.assertLess(site_tmpl.index("import oscar_reject_unsafe_paths"), site_tmpl.index("handle @federation_bearer"))
        self.assertIn("oscar_fed_[A-Za-z0-9_-]{16,256}$", site_tmpl)
        self.assertIn("header_up -Cookie", site_tmpl)

    def test_h16_blueprint_oidc_policy_redirect_regex_webauthn_and_per_site_secrets(self) -> None:
        bp = (REPO_ROOT / "blueprints" / "oscar-federation.yaml.tmpl").read_text(encoding="utf-8")
        self.assertIn("target: !KeyOf app-oscar-federation", bp)
        self.assertIn("target: !KeyOf app-oscar-ztna-edge", bp)
        self.assertIn("user_verification: __WEBAUTHN_UV__", bp)
        self.assertIn("webauthn_user_verification: __WEBAUTHN_UV__", bp)
        self.assertIn('access_token_validity: "__FORWARD_AUTH_VALIDITY__"', bp)

        m = re.search(r"url:\s*'([^']+)'", bp)
        self.assertIsNotNone(m)
        pattern = re.compile(m.group(1).replace("__HUB_DOMAIN_ESCAPED__", re.escape("hub.example.org")))
        for allowed in (
            "https://north-gate.hub.example.org/login/oidc/callback",
            "https://a.hub.example.org/login/oidc/callback",
            "https://site-12.hub.example.org/login/oidc/callback",
        ):
            self.assertIsNotNone(pattern.match(allowed), f"Should allow OIDC redirect: {allowed}")
        for blocked in (
            "https://north-gate-sandbox.hub.example.org/login/oidc/callback",
            "https://academy.hub.example.org/login/oidc/callback",
            "https://auth.hub.example.org/login/oidc/callback",
            "https://vpn.hub.example.org/login/oidc/callback",
            "https://portal.hub.example.org/login/oidc/callback",
            "https://console.hub.example.org/login/oidc/callback",
            "https://hub-gateway.hub.example.org/login/oidc/callback",
            "https://sub.north-gate.hub.example.org/login/oidc/callback",
        ):
            self.assertIsNone(pattern.match(blocked), f"Should block OIDC redirect: {blocked}")

        # Per-site tunnel secrets returned via POST /api/hub/admin/sso-secrets (no legacy global tunnelSharedSecret)
        code, sec_data, _ = self._req("POST", "/api/hub/admin/sso-secrets", body={})
        self.assertEqual(code, 200)
        self.assertNotIn("tunnelSharedSecret", sec_data)
        self.assertEqual(sec_data["siteTunnelSecrets"], {"north-gate": "per-site-north-gate-secret"})

    def test_h17_reserved_slugs_blocked_in_console(self) -> None:
        for bad_slug in (
            "hub-gateway",
            "oscar-hub-gateway",
            "auth",
            "vpn",
            "portal",
            "console",
            "api",
            "www",
            "academy",
            "academy-router",
            "north-sandbox",
            "oscar-hub-extra",
        ):
            c_add, err, _ = self._req(
                "POST",
                "/api/hub/admin/sites",
                body={"slug": bad_slug, "displayName": "Bad", "expireIn": "24h"},
            )
            self.assertEqual(c_add, 400, f"Reserved slug '{bad_slug}' must be blocked on add")
            self.assertIn("reserved", err.get("error", "").lower())

            c_del, _, _ = self._req("DELETE", f"/api/hub/admin/sites/{bad_slug}")
            self.assertEqual(c_del, 400, f"Reserved slug '{bad_slug}' must be blocked on delete")

    def test_m13_protected_accounts_inactive_recovery_crlf_and_role_session_revocation(self) -> None:
        # 1. CRLF / control chars in display name rejected
        c_crlf, _, _ = self._req(
            "POST",
            "/api/hub/admin/users/invite",
            body={
                "username": "alice",
                "email": "alice@example.org",
                "name": "Alice\r\nBcc: attacker@evil.example",
                "role": "operator",
            },
        )
        self.assertEqual(c_crlf, 400)

        # 2. Inviting akadmin or ak-outpost-* rejected
        for protected_u in ("akadmin", "ak-outpost-1234"):
            c_prot, _, _ = self._req(
                "POST",
                "/api/hub/admin/users/invite",
                body={"username": protected_u, "email": "p@example.org", "role": "viewer"},
            )
            self.assertEqual(c_prot, 400)

        # 3. create_recovery_link rejects akadmin, service_account, and suspended/inactive user
        def fake_ak_guards(method: str, path: str, payload=None):
            if path == "/core/users/1/":
                return {"pk": 1, "username": "akadmin", "is_active": True, "type": "internal"}
            if path == "/core/users/2/":
                return {"pk": 2, "username": "svc-bot", "is_active": True, "type": "service_account"}
            if path == "/core/users/3/":
                return {"pk": 3, "username": "suspended.user", "is_active": False, "type": "internal"}
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak_guards  # type: ignore[method-assign]
        for uid in (1, 2, 3):
            c_rec, _, _ = self._req("POST", f"/api/hub/admin/users/{uid}/recovery-link", body={})
            self.assertEqual(c_rec, 400, f"Recovery link should be blocked for user pk={uid}")

        # 4. update_user_role demotion revokes active Authentik sessions immediately
        calls: list[tuple[str, str]] = []

        def fake_ak_role(method: str, path: str, payload=None):
            calls.append((method, path))
            if method == "GET" and path == "/core/users/25/":
                return {"pk": 25, "username": "bob", "is_active": True, "type": "internal", "groups": ["g-admin"]}
            if method == "GET" and path.startswith("/core/groups/"):
                if "oscar-admins" in path:
                    return {"results": [{"pk": "g-admin", "name": "oscar-admins"}]}
                if "oscar-operators" in path:
                    return {"results": [{"pk": "g-op", "name": "oscar-operators"}]}
                if "oscar-viewers" in path:
                    return {"results": [{"pk": "g-view", "name": "oscar-viewers"}]}
            if method == "PATCH" and path == "/core/users/25/":
                self.assertEqual(payload, {"groups": ["g-view"]})
                return {"pk": 25}
            if method == "GET" and path.startswith("/core/authenticated_sessions/"):
                return {"results": [{"uuid": "sess-bob-1", "user": 25}, {"uuid": "sess-other", "user": 99}]}
            if method == "DELETE":
                return {}
            raise AssertionError(f"Unexpected call {method} {path}")

        self.cfg.authentik_request = fake_ak_role  # type: ignore[method-assign]
        c_role, r_data, _ = self._req("POST", "/api/hub/admin/users/25/role", body={"role": "viewer"})
        self.assertEqual(c_role, 200)
        self.assertEqual(r_data["revokedSessions"], 1)
        self.assertIn(("DELETE", "/core/authenticated_sessions/sess-bob-1/"), calls)
        self.assertNotIn(("DELETE", "/core/authenticated_sessions/sess-other/"), calls)

    def test_l9_l10_l12_csrf_origin_groups_regex_redaction_and_headers(self) -> None:
        # L-9: Missing Origin on POST rejected
        c_no_orig, _, _ = self._req("POST", "/api/hub/admin/backups", headers={"Origin": ""}, body={})
        self.assertEqual(c_no_orig, 403)

        # L-9: Comma in group name cannot spoof authentik Admins
        c_comma, _, _ = self._req(
            "GET",
            "/api/hub/admin/status",
            headers={"X-Authentik-Username": "tricky", "X-Authentik-Groups": "oscar-viewers,authentik Admins"},
        )
        self.assertEqual(c_comma, 403)

        # L-9: User with no recognized OSCAR/Hub group fails closed (403)
        c_nogrp, _, _ = self._req(
            "GET",
            "/api/hub/overview",
            headers={"X-Authentik-Username": "outsider", "X-Authentik-Groups": "unrelated-group"},
        )
        self.assertEqual(c_nogrp, 403)

        # L-9: Trailing newline rejected by \Z regexes
        self.assertIsNone(server.SLUG_RE.match("north-gate\n"))
        self.assertIsNone(server.JOB_ID_RE.match("20261129T120000Z-abcdef012345\n"))

        # L-10: Raw Authentik internal error body is NOT reflected in 502 responses
        orig_urlopen = urllib.request.urlopen

        def fake_urlopen(req, *args, **kwargs):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "authentik-server:9000" in url:
                raise urllib.error.HTTPError(
                    url=url,
                    code=500,
                    msg="Internal Server Error",
                    hdrs={},
                    fp=io.BytesIO(b"SECRET_DB_TRACEBACK_SENSITIVE_DETAIL"),
                )
            return orig_urlopen(req, *args, **kwargs)

        try:
            urllib.request.urlopen = fake_urlopen  # type: ignore[assignment]
            c_err, err_data, _ = self._req("GET", "/api/hub/admin/users")
        finally:
            urllib.request.urlopen = orig_urlopen  # type: ignore[assignment]
        self.assertEqual(c_err, 502)
        self.assertNotIn("SECRET_DB_TRACEBACK", err_data.get("error", ""))
        self.assertIn("HTTP 500", err_data.get("error", ""))

        # L-12: Referrer-Policy matches Caddy ('no-referrer')
        _, _, hdrs = self._req("GET", "/api/hub/overview")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")

        # L-10: app.js csvEscapeSafe handles leading-whitespace formula triggers
        app_js = (REPO_ROOT / "console" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn(r"/^[\s]*[=+\-@|]/", app_js)

    def test_m15_bounded_server_concurrency_cap(self) -> None:
        self.assertTrue(self.httpd.daemon_threads)
        # Exhaust semaphore and confirm immediate 503 backpressure without spawning unbounded threads
        acquired = 0
        while self.httpd._conn_sem.acquire(blocking=False):
            acquired += 1
        try:
            resp = self._raw_http(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            self.assertTrue(resp.startswith(b"HTTP/1.0 503"))
        finally:
            for _ in range(acquired):
                self.httpd._conn_sem.release()

    def test_site_maintenance_mode_endpoint_and_overview_fields(self) -> None:
        # Non-Hub-Admin (even oscar-admins!) must be rejected with 403
        code, _, _ = self._req(
            "POST",
            "/api/hub/admin/sites/north-gate/maintenance",
            headers={"X-Authentik-Username": "siteadmin", "X-Authentik-Groups": "oscar-admins"},
            body={"enabled": True, "reason": "Running regression"},
        )
        self.assertEqual(code, 403)

        # Unknown site -> 404
        code, _, _ = self._req(
            "POST",
            "/api/hub/admin/sites/missing-site/maintenance",
            body={"enabled": True},
        )
        self.assertEqual(code, 404)

        # Over-length reason -> 400
        code, _, _ = self._req(
            "POST",
            "/api/hub/admin/sites/north-gate/maintenance",
            body={"enabled": True, "reason": "x" * 161},
        )
        self.assertEqual(code, 400)

        # Hub Admin succeeds and enqueues set-maintenance job
        code, job, _ = self._req(
            "POST",
            "/api/hub/admin/sites/north-gate/maintenance",
            body={"enabled": True, "reason": "Automated regression testing", "allowUsers": "tyroneharris"},
        )
        self.assertEqual(code, 202)
        self.assertEqual(job["action"], "set-maintenance")

        # Write maintenance state to site .env and verify overview exposes it cleanly
        site_env = self.cfg.sites_dir / "north-gate.env"
        site_env.write_text(
            site_env.read_text(encoding="utf-8")
            + "MAINTENANCE_MODE=true\n"
            + "MAINTENANCE_REASON=Automated regression testing\n"
            + "MAINTENANCE_ALLOW_USERS=tyroneharris\n"
            + "MAINTENANCE_UPDATED_AT=2026-11-30T13:00:00Z\n",
            encoding="utf-8",
        )
        code, ov, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(code, 200)
        ng = next(s for s in ov["sites"] if s["slug"] == "north-gate")
        self.assertTrue(ng["maintenanceMode"])
        self.assertEqual(ng["maintenanceReason"], "Automated regression testing")
        self.assertEqual(ng["maintenanceAllowUsers"], ["tyroneharris"])
        # Non-Hub-Admin sees maintenance banner & reason, but bypass allowUsers list stays Hub-Admin-only
        code_u, ov_u, _ = self._req(
            "GET",
            "/api/hub/overview",
            headers={"X-Authentik-Username": "viewer1", "X-Authentik-Groups": "oscar-viewers"},
        )
        self.assertEqual(code_u, 200)
        ng_u = next(s for s in ov_u["sites"] if s["slug"] == "north-gate")
        self.assertTrue(ng_u["maintenanceMode"])
        self.assertEqual(ng_u["maintenanceAllowUsers"], [])

    def test_admin_status_returns_200_and_per_site_tunnel_secret_summary(self) -> None:
        # Regression: GET /api/hub/admin/status previously called removed cfg.tunnel_shared_secret()
        # and crashed with AttributeError -> Caddy HTTP 502.
        code, body, _ = self._req("GET", "/api/hub/admin/status")
        self.assertEqual(code, 200)
        ref = body["ssoReference"]
        self.assertEqual(ref["verifiedUserHeader"], "X-Authentik-Username")
        self.assertEqual(ref["verifiedGroupsHeader"], "X-Authentik-Groups")
        self.assertTrue(ref["hasOidcSecret"])
        self.assertTrue(ref["hasTunnelSecret"])
        self.assertGreaterEqual(ref["perSiteTunnelSecretCount"], 1)

    def test_academy_headscale_acl_json_and_unidirectional_isolation(self) -> None:
        raw_acl = (REPO_ROOT / "templates" / "headscale-acl.hujson.tmpl").read_text(encoding="utf-8")
        json_text = "\n".join(
            line for line in raw_acl.splitlines() if not line.lstrip().startswith("//")
        )
        parsed = json.loads(json_text)
        self.assertIn("tag:oscar-academy", parsed["tagOwners"])
        self.assertEqual(parsed["tagOwners"]["tag:oscar-academy"], ["oscar-academy@"])
        acls = parsed["acls"]
        self.assertTrue(
            any(
                rule.get("action") == "accept"
                and rule.get("src") == ["tag:oscar-hub-gateway"]
                and rule.get("dst") == ["tag:oscar-academy:18445"]
                for rule in acls
            ),
            "Missing strict unidirectional tag:oscar-hub-gateway -> tag:oscar-academy:18445 rule",
        )
        for rule in acls:
            for src in rule.get("src", []):
                self.assertNotIn("oscar-academy", src, f"Academy must never initiate traffic: {rule}")
            for dst in rule.get("dst", []):
                if "oscar-academy" in dst:
                    self.assertEqual(dst, "tag:oscar-academy:18445")

    def test_academy_caddy_template_and_site_cors_isolation(self) -> None:
        site_tmpl = (REPO_ROOT / "templates" / "caddy-site.caddy.tmpl").read_text(encoding="utf-8")
        self.assertIn("hub-gateway|academy|[a-z0-9-]+-sandbox", site_tmpl)

        ac_tmpl = (REPO_ROOT / "templates" / "caddy-academy.caddy.tmpl").read_text(encoding="utf-8")
        for required in (
            "import oscar_security_headers",
            "import oscar_strip_spoofed_identity",
            "request_header -X-Oscar-Academy-Secret",
            "request_header -X-Oscar-Academy-User",
            "request_header -X-Oscar-Academy-Groups",
            "request_header -X-Oscar-Tunnel-Secret",
            "request_header -X-Hub-Academy-Router-Secret",
            "import oscar_reject_unsafe_paths",
            "import oscar_authentik_forward_auth",
            "flush_interval -1",
            "header_up X-Authentik-Username {http.request.header.X-Authentik-Username}",
            "header_up X-Authentik-Uid {http.request.header.X-Authentik-Uid}",
            "header_up X-Authentik-Groups {http.request.header.X-Authentik-Groups}",
            "header_up X-Oscar-Academy-User {http.request.header.X-Authentik-Username}",
            "header_up X-Oscar-Academy-Groups {http.request.header.X-Authentik-Groups}",
            "header_down -Access-Control-Allow-Origin",
            "header_down -Access-Control-Allow-Credentials",
        ):
            self.assertIn(required, ac_tmpl)
        self.assertNotIn("@federation_bearer", ac_tmpl)
        self.assertNotIn('Access-Control-Allow-Credentials "true"', ac_tmpl)
        self.assertLess(
            ac_tmpl.index("request_header -X-Oscar-Academy-Secret"),
            ac_tmpl.index("__ACADEMY_SECRET_HEADER_LINE__"),
        )

    def test_academy_overview_omitted_when_unconfigured_and_surfaced_when_configured(self) -> None:
        # 1. Unconfigured -> /api/hub/overview omits 'academy' completely (zero visual noise)
        code, ov, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(code, 200)
        self.assertNotIn("academy", ov)

        # 2. Configure Academy in tunnel mode + online WireGuard peer
        (self.console_dir / "status.json").write_text(
            json.dumps(
                {
                    "agentActive": True,
                    "updatedAt": "2026-12-06T07:00:00Z",
                    "wireguardNodes": [
                        {"name": "oscar-north-gate", "online": True, "ipv4": "100.64.0.5"},
                        {
                            "name": "oscar-academy",
                            "online": True,
                            "ipv4": "100.64.0.9",
                            "lastSeen": "2026-12-06T07:00:00Z",
                        },
                    ],
                    "containers": [{"service": "caddy", "state": "running", "health": "healthy"}],
                }
            ),
            encoding="utf-8",
        )
        (self.meta_dir / "academy.json").write_text(
            json.dumps(
                {
                    "enabled": True,
                    "slug": "academy",
                    "displayName": "OSCAR Academy",
                    "mode": "tunnel",
                    "nodeName": "oscar-academy",
                    "localUpstream": "",
                    "hostname": "academy.hub.example.org",
                    "url": "https://academy.hub.example.org/",
                    "maintenanceMode": False,
                    "maintenanceReason": "",
                    "maintenanceAllowUsers": ["tyroneharris"],
                }
            ),
            encoding="utf-8",
        )
        (self.secrets_dir / "academy-secrets").mkdir(parents=True, exist_ok=True)
        (self.secrets_dir / "academy-secrets" / "academy.txt").write_text(
            "a" * 64 + "\n", encoding="utf-8"
        )

        # Hub Admin sees full academy metadata including WireGuard IP
        code_adm, ov_adm, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(code_adm, 200)
        self.assertIn("academy", ov_adm)
        ac_adm = ov_adm["academy"]
        self.assertTrue(ac_adm["enabled"])
        self.assertEqual(ac_adm["url"], "https://academy.hub.example.org/")
        self.assertEqual(ac_adm["displayName"], "OSCAR Academy")
        self.assertEqual(ac_adm["mode"], "tunnel")
        self.assertTrue(ac_adm["online"])
        self.assertEqual(ac_adm["wireguardIp"], "100.64.0.9")
        self.assertEqual(ac_adm["nodeName"], "oscar-academy")

        # Hub Admin can reveal Academy shared secret via POST /api/hub/admin/sso-secrets
        sec_code, sec_body, _ = self._req("POST", "/api/hub/admin/sso-secrets", body={})
        self.assertEqual(sec_code, 200)
        self.assertEqual(sec_body.get("academySecret"), "a" * 64)

        # Non-Hub-Admin sees Academy launch card data without internal WireGuard IP/nodeName/allowUsers (L-10)
        op_hdrs = {"X-Authentik-Username": "op1", "X-Authentik-Groups": "oscar-operators"}
        code_op, ov_op, _ = self._req("GET", "/api/hub/overview", headers=op_hdrs)
        self.assertEqual(code_op, 200)
        self.assertIn("academy", ov_op)
        ac_op = ov_op["academy"]
        self.assertTrue(ac_op["enabled"])
        self.assertEqual(ac_op["url"], "https://academy.hub.example.org/")
        self.assertEqual(ac_op["displayName"], "OSCAR Academy")
        self.assertTrue(ac_op["online"])
        self.assertEqual(ac_op["wireguardIp"], "")
        self.assertEqual(ac_op["nodeName"], "")
        self.assertEqual(ac_op["maintenanceAllowUsers"], [])

        # 3. Local-upstream mode surfaces online=True and hides internal localUpstream from non-admins
        (self.meta_dir / "academy.json").write_text(
            json.dumps(
                {
                    "enabled": True,
                    "slug": "academy",
                    "displayName": "OSCAR Academy",
                    "mode": "local-upstream",
                    "nodeName": "",
                    "localUpstream": "198.51.100.25:18445",
                }
            ),
            encoding="utf-8",
        )
        _, ov_local_adm, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(ov_local_adm["academy"]["mode"], "local-upstream")
        self.assertTrue(ov_local_adm["academy"]["online"])
        self.assertEqual(ov_local_adm["academy"]["localUpstream"], "198.51.100.25:18445")
        _, ov_local_op, _ = self._req("GET", "/api/hub/overview", headers=op_hdrs)
        self.assertEqual(ov_local_op["academy"]["localUpstream"], "")

        # 4. Symlink academy.json is rejected & omitted
        (self.meta_dir / "academy.json").unlink()
        (self.meta_dir / "academy.json").symlink_to(self.meta_dir / "hub.env")
        _, ov_sym, _ = self._req("GET", "/api/hub/overview")
        self.assertNotIn("academy", ov_sym)

    def test_caddy_templates_reassert_identity_headers_and_strip_sandbox_tunnel_secret(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        caddyfile = (repo_root / "templates" / "Caddyfile.tmpl").read_text(encoding="utf-8")
        site_tmpl = (repo_root / "templates" / "caddy-site.caddy.tmpl").read_text(encoding="utf-8")

        self.assertIn("header_up X-Authentik-Username {http.request.header.X-Authentik-Username}", caddyfile)
        self.assertIn("header_up X-Authentik-Groups {http.request.header.X-Authentik-Groups}", caddyfile)
        self.assertIn("header_up X-Authentik-Username {http.request.header.X-Authentik-Username}", site_tmpl)
        self.assertIn("header_up X-Authentik-Groups {http.request.header.X-Authentik-Groups}", site_tmpl)

        sandbox_split = site_tmpl.split("\n__SITE_SLUG__-sandbox.__HUB_DOMAIN__ {", 1)
        self.assertEqual(len(sandbox_split), 2)
        sandbox_block = sandbox_split[1]
        self.assertNotIn("__TRUSTED_SECRET_HEADER_LINE__", sandbox_block)
        self.assertIn("header_up -X-Oscar-Tunnel-Secret", sandbox_block)
        self.assertIn("header_up -X-Hub-Internal-Secret", sandbox_block)

    def test_academy_live_pool_and_drain_badge_contract(self) -> None:
        (self.meta_dir / "academy.json").write_text(
            json.dumps(
                {
                    "enabled": True,
                    "slug": "academy",
                    "displayName": "OSCAR Academy",
                    "mode": "tunnel",
                    "nodeName": "oscar-academy",
                    "hostname": "academy.hub.example.org",
                    "url": "https://academy.hub.example.org/",
                }
            ),
            encoding="utf-8",
        )
        # 1. Older proxy (no academyLive in status.json) gracefully omits academy.live
        (self.console_dir / "status.json").write_text(
            json.dumps({"wireguardNodes": [{"name": "oscar-academy", "online": True, "ipv4": "100.64.0.9"}]}),
            encoding="utf-8",
        )
        code, ov, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(code, 200)
        self.assertNotIn("live", ov["academy"])

        # 2. v4.6.4+ proxy exposes sanitized zero-PII live seat & drain metrics (strips extra PII keys)
        (self.console_dir / "status.json").write_text(
            json.dumps(
                {
                    "wireguardNodes": [{"name": "oscar-academy", "online": True, "ipv4": "100.64.0.9"}],
                    "academyLive": {
                        "activeSessions": 3,
                        "effectiveMaxSessions": 4,
                        "configuredMaxSessions": 6,
                        "waitingCount": 2,
                        "draining": True,
                        "drainReason": "Upgrading\nAcademy",
                        "orgSopConfigured": True,
                        "version": "4.6.4",
                        "usernames": ["alice", "bob"],
                    },
                }
            ),
            encoding="utf-8",
        )
        for hdrs in (None, {"X-Authentik-Username": "op1", "X-Authentik-Groups": "oscar-operators"}):
            code, ov2, _ = self._req("GET", "/api/hub/overview", headers=hdrs)
            self.assertEqual(code, 200)
            live = ov2["academy"].get("live")
            self.assertIsInstance(live, dict)
            self.assertEqual(live["activeSessions"], 3)
            self.assertEqual(live["effectiveMaxSessions"], 4)
            self.assertEqual(live["configuredMaxSessions"], 6)
            self.assertEqual(live["waitingCount"], 2)
            self.assertTrue(live["draining"])
            self.assertEqual(live["drainReason"], "UpgradingAcademy")
            self.assertTrue(live["orgSopConfigured"])
            self.assertEqual(live["version"], "4.6.4")
            self.assertNotIn("usernames", live)

        # 3. Console UI renders live seat & drain badges cleanly without .innerHTML
        app_js = (Path(__file__).resolve().parent.parent / "console" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("academy-live-seats-badge", app_js)
        self.assertIn("academy-live-draining-badge", app_js)
        self.assertIn("academy-pool-nodes-badge", app_js)
        self.assertNotIn(".innerHTML", app_js)

    def test_multi_node_academy_pool_overview_l10_redaction_and_node_secrets(self) -> None:
        (self.meta_dir / "academy.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "enabled": True,
                    "slug": "academy",
                    "displayName": "OSCAR Academy",
                    "mode": "tunnel",
                    "nodeName": "oscar-academy",
                    "localUpstream": "",
                    "hostname": "academy.hub.example.org",
                    "url": "https://academy.hub.example.org/",
                    "nodes": [
                        {
                            "id": "oscar-academy",
                            "displayName": "Academy Node 1",
                            "mode": "tunnel",
                            "nodeName": "oscar-academy",
                            "localUpstream": "",
                            "secretFile": "academy.txt",
                        },
                        {
                            "id": "oscar-academy-2",
                            "displayName": "Academy Node 2",
                            "mode": "tunnel",
                            "nodeName": "oscar-academy-2",
                            "localUpstream": "",
                            "secretFile": "node-oscar-academy-2.txt",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.secrets_dir / "academy-secrets").mkdir(parents=True, exist_ok=True)
        (self.secrets_dir / "academy-secrets" / "academy.txt").write_text("1" * 64 + "\n", encoding="utf-8")
        (self.secrets_dir / "academy-secrets" / "node-oscar-academy-2.txt").write_text("2" * 64 + "\n", encoding="utf-8")
        (self.console_dir / "status.json").write_text(
            json.dumps(
                {
                    "wireguardNodes": [
                        {"name": "oscar-academy", "online": True, "ipv4": "100.64.0.9"},
                        {"name": "oscar-academy-2", "online": True, "ipv4": "100.64.0.10"},
                    ],
                    "academyLive": {
                        "activeSessions": 3,
                        "effectiveMaxSessions": 8,
                        "configuredMaxSessions": 10,
                        "waitingCount": 0,
                        "draining": False,
                        "drainReason": "",
                        "orgSopConfigured": True,
                        "version": "4.6.5",
                        "totalNodes": 2,
                        "healthyNodes": 2,
                        "openNodes": 1,
                        "drainingNodes": 1,
                        "nodes": [
                            {
                                "id": "oscar-academy",
                                "displayName": "Academy Node 1",
                                "mode": "tunnel",
                                "nodeName": "oscar-academy",
                                "localUpstream": "",
                                "reachable": True,
                                "activeSessions": 2,
                                "effectiveMaxSessions": 4,
                                "configuredMaxSessions": 4,
                                "waitingCount": 0,
                                "draining": True,
                                "drainReason": "Patching Node 1",
                                "version": "4.6.5",
                                "usernames": ["leak-check"],
                            },
                            {
                                "id": "oscar-academy-2",
                                "displayName": "Academy Node 2",
                                "mode": "tunnel",
                                "nodeName": "oscar-academy-2",
                                "localUpstream": "",
                                "reachable": True,
                                "activeSessions": 1,
                                "effectiveMaxSessions": 6,
                                "configuredMaxSessions": 6,
                                "waitingCount": 0,
                                "draining": False,
                                "drainReason": "",
                                "version": "4.6.5",
                            },
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )

        # 1. Hub Admin sees full per-node breakdown (stripped of PII) and per-node secrets
        c_adm, ov_adm, _ = self._req("GET", "/api/hub/overview")
        self.assertEqual(c_adm, 200)
        ac_adm = ov_adm["academy"]
        self.assertTrue(ac_adm["pooled"])
        self.assertTrue(ac_adm["online"])
        self.assertEqual(len(ac_adm["nodes"]), 2)
        self.assertEqual(ac_adm["nodes"][1]["wireguardIp"], "100.64.0.10")
        self.assertEqual(ac_adm["live"]["totalNodes"], 2)
        self.assertEqual(ac_adm["live"]["healthyNodes"], 2)
        self.assertEqual(ac_adm["live"]["drainingNodes"], 1)
        self.assertFalse(ac_adm["live"]["draining"])
        self.assertEqual(len(ac_adm["live"]["nodes"]), 2)
        self.assertNotIn("usernames", ac_adm["live"]["nodes"][0])

        c_sec, sec_body, _ = self._req("POST", "/api/hub/admin/sso-secrets", body={})
        self.assertEqual(c_sec, 200)
        self.assertEqual(sec_body["academySecret"], "1" * 64)
        self.assertEqual(
            sec_body["academyNodeSecrets"],
            {"oscar-academy": "1" * 64, "oscar-academy-2": "2" * 64},
        )

        # 2. L-10: Non-Hub-Admin receives ONLY aggregated zero-PII counts, ZERO per-node topology or IPs
        op_hdrs = {"X-Authentik-Username": "op1", "X-Authentik-Groups": "oscar-operators"}
        c_op, ov_op, _ = self._req("GET", "/api/hub/overview", headers=op_hdrs)
        self.assertEqual(c_op, 200)
        ac_op = ov_op["academy"]
        self.assertTrue(ac_op["pooled"])
        self.assertEqual(ac_op["nodeName"], "")
        self.assertEqual(ac_op["wireguardIp"], "")
        self.assertEqual(ac_op["localUpstream"], "")
        self.assertNotIn("nodes", ac_op)
        live_op = ac_op["live"]
        self.assertEqual(live_op["activeSessions"], 3)
        self.assertEqual(live_op["effectiveMaxSessions"], 8)
        self.assertEqual(live_op["totalNodes"], 2)
        self.assertEqual(live_op["healthyNodes"], 2)
        self.assertEqual(live_op["drainingNodes"], 1)
        self.assertFalse(live_op["draining"])
        self.assertNotIn("nodes", live_op)


if __name__ == "__main__":
    unittest.main()
