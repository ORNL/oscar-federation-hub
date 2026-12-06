## Summary
<!-- Concise explanation of the change, affected Hub component(s), and rationale. -->

## Related Issues / Coordinated PRs
<!-- Link tracking issues or coordinated PRs in ORNL/oscar, ORNL/osh-oakridge-modules, or ORNL/oscar-viewer. -->
- Tracking Issue:
- Coordinated PR(s) (if cross-repo):

## Zero-Trust Architecture & Security Checklist
Verify against [`AGENTS.md`](../AGENTS.md) before marking Ready for Review:

- [ ] **Zero `docker.sock` & Container Isolation:** No container mounts `/var/run/docker.sock`; services retain `cap_drop: ALL`, `no-new-privileges: true`, `read_only: true` (where applicable), unprivileged UIDs, and 5-network segmentation (`caddy_edge_net`, internal `authentik_db_net`, `console_net`, `headscale_net`, `tunnel_net`).
- [ ] **Mandatory Per-Site Secrets & ZTNA Edge Hardening:** Preserves per-site `0600` tunnel secrets (no global fallback), zero cross-subdomain credentialed CORS, path-differential rejection before `@federation_bearer`, `policy-oscar-require-role-group` on OIDC + forward-auth, `authentik Admins`-only Control Center admin, and `O_NOFOLLOW` host-agent/backup safety.
- [ ] **Per-Site Maintenance Mode & OSCAR Academy Isolation:** Preserves `oscar-hub.sh maintenance on|off|status` (`503` responses with `authentik Admins` + allowlist bypass) and OSCAR Academy isolation (`tag:oscar-academy` -> `:18445` / `--local-upstream`, `X-Oscar-Academy-Secret`, `forward_auth` only, reserved `academy` slug, auto-hidden when disabled).
- [ ] **Caddyfile Validation & Upgrade Safety Guards:** Rendered Caddyfile validated against updated Compose mounts before recreating `caddy` (`run_compose run --rm --no-deps ... caddy validate`); preserves pinned `versions.env` tags, PostgreSQL major-version block, Authentik sequential-minor guard, signed-upgrade checks, and atomic encrypted backup/rollback.
- [ ] **Sanitization:** Zero real Hub domains, Tailscale/tailnet FQDNs, private RFC 1918 IPs, credentials, tokens, or private keys in code, templates, tests, or docs (RFC 5737 / `*.example.org` placeholders only).

## Verification
<!-- Paste exact verification commands and outcomes executed locally. -->
- [ ] `shellcheck oscar-hub.sh tests/test-oscar-hub.sh` passes
- [ ] `bash tests/test-oscar-hub.sh` (including `tests/test_console.py` unit suite) passes
- [ ] Repository hygiene check (`.github/workflows/ci.yml`) passes
