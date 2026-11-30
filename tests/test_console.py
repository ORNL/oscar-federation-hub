#!/usr/bin/env python3
"""Unit tests for OSCAR Federation Hub Control Center & Breaking-Change Guard."""

from __future__ import annotations

import json
import os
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
        cur = {"AUTHENTIK_VERSION": "2026.8.7"}
        tgt = {"AUTHENTIK_VERSION": "2026.10.1"}
        plan = compatibility.evaluate_upgrade_plan(cur, tgt)
        self.assertFalse(plan["blocked"])
        self.assertTrue(any("Authentik" in w for w in plan["warnings"]))

    def test_authentik_skipped_minor_blocked(self) -> None:
        cur = {"AUTHENTIK_VERSION": "2026.8.7"}
        tgt = {"AUTHENTIK_VERSION": "2026.12.0"}
        plan = compatibility.evaluate_upgrade_plan(cur, tgt)
        self.assertTrue(plan["blocked"])
        self.assertTrue(any("skips an intermediate minor release" in b for b in plan["blockers"]))

    def test_authentik_downgrade_blocked(self) -> None:
        cur = {"AUTHENTIK_VERSION": "2026.10.0"}
        tgt = {"AUTHENTIK_VERSION": "2026.8.7"}
        plan = compatibility.evaluate_upgrade_plan(cur, tgt)
        self.assertTrue(plan["blocked"])

    def test_upstream_advisory_classifier(self) -> None:
        self.assertEqual(
            compatibility.classify_upstream_delta("Headscale", "v0.29.8", "v0.29.8")["level"],
            "up-to-date",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Caddy", "2.11.9-alpine", "v2.11.10")["level"],
            "patch",
        )
        self.assertEqual(
            compatibility.classify_upstream_delta("Authentik", "2026.8.7", "version/2026.12.0")["level"],
            "major",
        )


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
        (self.backups_dir / "oscar-hub-backup-20261129T120000Z.tar.gz").write_bytes(b"fake-tgz")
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
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(self.cfg))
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
        self.assertEqual(data["sites"][0]["wireguardIp"], "100.64.0.5")

        for admin_path in (
            "/api/hub/admin/status",
            "/api/hub/admin/users",
            "/api/hub/admin/backups/oscar-hub-backup-20261129T120000Z.tar.gz/download",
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

        # Legitimate backup download succeeds
        dl_code, dl_data, _ = self._req(
            "GET", "/api/hub/admin/backups/oscar-hub-backup-20261129T120000Z.tar.gz/download"
        )
        self.assertEqual(dl_code, 200)
        self.assertEqual(dl_data["raw"], b"fake-tgz")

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


if __name__ == "__main__":
    unittest.main()
