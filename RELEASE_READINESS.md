# Release readiness report

Status date: 2026-12-15. Branch `arena/072a8303-mcpaw` (based on `main`
`6f3cc0f` plus PR #7 refined in `a25e7e3`).

**Overall: engineering-complete for this PR, not yet released.**
Implementation, local gates and the full GitHub Actions matrix are green on
this head (`11b8f42`): 20/20 checks pass - tests on Linux, Windows and
macOS across Python 3.10-3.13, lint/Bandit/build, CodeQL, dependency
review (fallback mode) and the local pip-audit gate (workflow run
`49495782702` and siblings). The accepted residuals in section 4 remain;
publishing a release still requires operator approval and the dependency
graph settings change.

## 1. Verification performed in this workspace

| Gate | Command | Result |
| --- | --- | --- |
| Tests | `PYTHONPATH=src .venv/bin/python -m pytest` | **239 passed, 1 skipped** (skip = real bubblewrap integration; `bwrap` not installed here), 0 failed, Linux Python 3.11 |
| Lint | `.venv/bin/ruff check .` | All checks passed |
| Static security | `.venv/bin/bandit -q -r src -c pyproject.toml` | Exit 0, 0 issues |
| Dependency audit | `pip-audit -r runtime-requirements.txt` (local gate recipe) | "No known vulnerabilities found", exit 0 |
| Text policy | `python3 scripts/check_text.py` | OK |
| Docs parse | `markdown-it-py` load of all `*.md` | No errors |
| Workflow YAML | `yaml.safe_load` of `.github/workflows/*.yml` | Parsed; policy tests in `tests/test_repository.py` pass |
| Package build | `python -m build` | wheel + sdist produced |
| Artifact check | `twine check dist/*` | Passed |

Historical evidence (PR #7 head `a25e7e3`): 202 tests passed on Linux CI,
CodeQL pass; Ubuntu CI run `49474236573` green; Windows run had 2 failures
now fixed by SR-01/SR-02; Dependency Review run `49474236580` failed because
the repository dependency graph is disabled (R-03/SR-03 addressed with the
fallback gate).

## 2. Acceptance criteria status

| Criterion | Status | Evidence / note |
| --- | --- | --- |
| Unauthorised client cannot access tools | Enforced | Bearer auth + lockout; per-token scopes; stdio (local process) documented exception |
| One token cannot exceed its permissions | Enforced | Exact-scope authorisation re-checked per call; `tools/list` filtered per token |
| Per-token discovery leaks nothing | Enforced | `test_server_info_exposes_no_secrets`; policy summary excludes other scopes |
| Revoked / expired tokens stop working | Enforced | `test_rejected_token`, `test_valid_non_expired_token`, revoke command |
| Destructive operations require authorisation | Enforced | Policy + approvals `sensitive` default (R-01); approval digest binding (SR-05) |
| Shell cannot silently bypass selected isolation | Enforced | `auto` fails closed without bubblewrap; `unsafe-direct` needs `allow_unsafe` (SR-04, tests) |
| Filesystem attacks resisted | Enforced with residuals | `O_NOFOLLOW` `dir_fd` walks (SR-08) + symlink/hardlink tests; non-Linux `EACCES` fallback window documented below |
| Approvals cannot be replayed / substituted | Enforced | Canonical digest, `O_EXCL`, one-time consumption, expiry, revoke (SR-05 tests) |
| No secrets in logs | Enforced | Redaction pipeline + `tests/test_redaction.py`; identity/session ids are non-secret labels |
| Restarts do not widen permissions | Enforced | Config-driven; safe `DEFAULTS` (R-01); restart test uses explicit safe config |
| Tunnel failure cannot expose an unsecured server | Enforced with residual | Auth, Origin and host checks apply regardless of tunnel; residual: service still listens on loopback while running (documented) |
| All supported transports work with tested clients | Partial | HTTP/SSE/stdio protocol e2e tests pass; verification with Claude/ChatGPT is manual and documented |
| Install / upgrade works cross-platform | Enforced by CI | Linux, Windows and macOS matrix green on `11b8f42` (12 test jobs, Python 3.10-3.13) |
| Critical CI/security checks pass | Enforced by CI | 20/20 checks green on `11b8f42`: pytest matrix, ruff/Bandit/build, CodeQL, dependency gate (fallback mode), installer smoke, PowerShell syntax; local gates also green (pytest 239 passed + 1 skipped, ruff, bandit, pip-audit, text policy, build + twine) |

## 3. What changed since `main` (review units)

| Unit | Commit(s) | Tests |
| --- | --- | --- |
| Phase 0 reviews (architecture, security, threat model, roadmap, compatibility) | `f5e1e7b` | n/a (documents) |
| SR-01/SR-02 Windows test portability | `fc26290` | config + tools tests |
| SR-03 CI supply-chain hardening | `65574b2` | workflow policy tests |
| R-01 safe first-install defaults | `6423516` | policy/config/cli defaults tests |
| SR-05/SR-07 approval + session identity | `6b67e60` | approvals + middleware tests |
| SR-06 tamper-evident audit + CLI | `52e3d11` | audit + cli tests |
| SR-08 filesystem fd walks | `5bf7939` | security tests (symlink, hardlink, content) |
| SR-04 execution backend + `run_argv` | `51fb143` | execution tests (16) + protocol e2e |

## 4. Remaining work before a release (from ROADMAP/SECURITY_REVIEW)

1. ~~CI verdict~~ **Done**: all 20 checks green on `11b8f42` (Linux,
   Windows, macOS; ruff, Bandit, CodeQL, dependency gate). One CI-found
   test bug (bubblewrap present on runners) was fixed in `3ebaf59`; the
   stale `macos-13` runner label was replaced with `macos-latest` in
   `11b8f42`.
2. **Dependency graph**: Settings > General > Dependency graph enable, after which the
   native Dependency Review job becomes enforcing (currently visible
   warning + local pip-audit gate).
3. Real bubblewrap e2e run on a Linux host with `bwrap` installed (test is
   present and self-skips otherwise).
4. Documented/accepted residuals stay disclosed: plaintext recovery copy in
   `tokens.json`, local same-user tamper capabilities (chain detects, does
   not prevent), no OS sandbox on Windows/macOS, in-memory quotas, stdio
   local exception, `EACCES` walk-to-open fallback on non-Linux.
5. Phase 2+ items (OAuth 2.1, active-session revocation, persistent quotas,
   Windows Job Objects, macOS Seatbelt, audit signing) remain future work
   per ROADMAP.md; none of them may be described as available.

## 5. How to re-run verification

```bash
python3 -m venv .venv && .venv/bin/pip install -e .[dev] bandit pip-audit twine markdown-it-py
PYTHONPATH=src .venv/bin/python -m pytest
.venv/bin/ruff check .
.venv/bin/bandit -q -r src -c pyproject.toml
python3 scripts/check_text.py
python3 -m build && .venv/bin/twine check dist/*
```
