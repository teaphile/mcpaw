# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Engineering refresh: architecture/security/threat/roadmap/compatibility
reviews, safer first-install defaults, and eight confirmed security defects
fixed with regression tests. Details below; see `SECURITY_REVIEW.md` for the
full evidence table.

### Added

- `ARCHITECTURE.md`, `THREAT_MODEL.md`, `ROADMAP.md`, `COMPATIBILITY.md` and
  `SECURITY_REVIEW.md` (confirmed / fixed / accepted / remaining / future).
- `run_argv`: structured argv execution with no shell interpretation, run
  under a pluggable execution backend.
- Execution backends (`execution.backend`): `auto` (bubblewrap when usable,
  fail-closed otherwise), `bwrap` (rootless Linux sandbox: read-only root,
  private PID/IPC/UTS/net namespaces, private tmpfs, allowed roots bound
  read-write, denied roots shadowed, `--die-with-parent`), and
  `unsafe-direct` (explicit `execution.allow_unsafe` opt-in, no isolation).
- Hash-chained audit log: every record carries `seq`, `prev_hash` and
  `hash`; `mcp-anywhere audit --verify` recomputes the chain across rotation
  segments and exits non-zero on tampering, deletion or reordering.
- Approval integrity: pending requests embed a canonical SHA-256 digest of
  the exact (tool, arguments) plus request/token/session ids; decisions are
  `O_EXCL` first-wins, digest-checked, one-time and consumable exactly once.
- `mcp-anywhere revoke <id>` to withdraw pending approvals; session identity
  (`Mcp-Session-Id` / `X-MCPANYWHERE-Session`) and token id are bound into
  approvals and audit records; stdio sessions get a per-process identity.
- Workflow policy tests: every GitHub Action must be pinned to a full commit
  SHA, checkouts must set `persist-credentials: false`, and workflows must
  declare explicit permissions.

### Changed

- **Safe first-install defaults**: fresh configuration is now the `readonly`
  profile - `read_only=true`, `allow_shell=false`, `allowed_roots=["~"]`
  (installs replace it with a dedicated workspace), `health_public=false`,
  `approvals.mode=sensitive`. `balanced`/`power` are explicit opt-ins.
  `access grant` of a destructive tool clears read-only so the grant is not a
  silent no-op.
- Dependency review workflow: the native GitHub gate runs only when the
  repository dependency graph is enabled (otherwise it emits a visible
  warning with the settings URL - never a fake pass), and a blocking local
  pip-audit gate always audits the pyproject runtime dependency closure
  against OSV and rejects direct URL/VCS dependencies.
- All GitHub Actions pinned to release commit SHAs (checkout v4.4.0,
  setup-python v5.6.0, upload-artifact v4.6.2, dependency-review v4.9.0,
  codeql v3.39.7) with `persist-credentials: false`.
- `run_command` result now reports `backend`, `isolated` and a warning when
  it runs unisolated; execution never silently downgrades an isolation
  backend.
- `scripts/check_text.py` allows box-drawing characters (U+2500-U+257F)
  inside Markdown diagrams only; everywhere else stays ASCII + Devanagari.

### Fixed

- Windows CI portability: `MCP_ALLOWED_ROOTS` list separator now uses
  `os.pathsep` in tests, and the `run_command` cwd assertion uses the
  structured `cwd` field with `os.path.normcase` instead of Git Bash `pwd`
  output (SR-01, SR-02).
- Approval replay/substitution: decisions without a matching digest are
  rejected, decisions are consumed atomically before approval returns, and
  revocation unblocks waiters (SR-05).
- Audit tampering is now detectable via the hash chain (SR-06).
- Filesystem TOCTOU: reads and writes reach files through component-wise
  `O_NOFOLLOW` `dir_fd` walks; symlinked intermediate components fail closed
  (SR-08).
- Shell execution no longer bypasses a selected isolation backend: `auto`
  fails closed without bubblewrap instead of running unisolated (SR-04).

## [1.0.0] - 2026-12-15

First public release of MCPANYWHERE. It supersedes the unpublished prototype
that lived in the repository before this work. Config and token files from that
prototype are migrated; service units from it can be removed by the uninstall
scripts, which recognise both managed markers.

### Highlights

- One-call automatic installation on Linux, macOS and Windows: private `uv`,
  private Python, private virtualenv, package, token, user service, supervised
  tunnel when a stable provider is configured, and a permanent local-only
  service otherwise.
- A guided nine-question manual setup that explains required versus optional
  components, what each choice installs, what access it grants, what leaves the
  machine and what risk remains. Nothing is written before the final `YES`.
- Runtime manual access control: `access show|grant|revoke|shell|readonly|
  approvals|policy|profile|root|deny-root|allow-command|deny-command|rate|
  quota|host`, plus `token`, `approvals`, `config` and `doctor` commands.
- Thirteen tools behind one policy/audit gate, four capability profiles,
  human-in-the-loop approvals, quotas, rate limits and command allow/deny lists.
- Streamable HTTP, legacy SSE and zero-network stdio transports.
- Cross-platform user services: systemd user + linger, LaunchAgent, Scheduled
  Task, or a cron `@reboot` fallback.
- A professional, ASCII-only output hierarchy: one framed wordmark owned by
  the Python CLI, compact `[BOOTSTRAP]` progress from installers, labelled
  sections, `[ OK ]` / `[WARN]` / `[FAIL]` statuses and JSON diagnostics.
- Full governance set: CI matrix, CodeQL, dependency review, release
  artifacts, Dependabot, issue templates, security policy, contribution guide,
  code of conduct, support guide and an honest comparison with related MCP
  systems.

### Security model

- 256-bit tokens stored as SHA-256 digests with constant-time verification,
  scoped expiry, revocation and rotation. A `0600` plaintext recovery copy
  remains necessary for URL-only clients; this is disclosed explicitly.
- Least-privilege tokens: new primary tokens receive **exact tool-name
  scopes** derived from the active policy, secondary tokens default to `read`,
  and `tools/list` is filtered per token. Wildcards are accepted only for
  explicit operator overrides and are flagged by `doctor`.
- Host allowlist, Origin and `Sec-Fetch-Site` validation, loopback-only bind,
  DNS-rebinding protection, `Referrer-Policy: no-referrer`, `no-store`, CSP,
  frame denial, `nosniff`, COOP/CORP and a hidden-by-default `/health`.
- Declared and streamed body limits, request ids, generic 500 responses,
  auth-failure lockout and rate limiting that refuses spoofed proxy headers.
- Structured JSONL audit log with redaction, log-injection safety, rotation
  and `0600` permissions; auth failures and config changes are audited.
- Symlink-resistant file IO (`O_NOFOLLOW`, fd re-validation, atomic replace,
  hard-link protection), a path jail, credential denylist, always-protected
  own state, scrubbed command environment and process-group timeout kill.
- Verified tunnel downloads: HTTPS host allowlist, size caps, archive member
  validation and optional SHA-256 pinning. No token in process arguments.
- Validated configuration schema, corrupt-file quarantine, typed environment
  overrides, atomic private writes and `0700` directories.
- `doctor` with 30+ checks, `--json` and `--strict`, including wildcard-scope
  and stale-scope warnings.

### Known limitations

Documented in [docs/limitations.md](docs/limitations.md) and
[docs/security.md](docs/security.md): a leaked URL is a leaked credential;
there is no OS sandbox; the shell is not confined by the file jail; the
tunnel provider terminates TLS; a local process as the same user can read
state; OAuth 2.1 discovery is not implemented; quotas and rate buckets are
per-process; binary downloads are not signature-verified by default.

### Validation

- 202 unit, security, middleware, service, CLI, tunnel, repository-policy
  and live MCP protocol tests.
- Ruff, Bandit, `compileall`, shell syntax, YAML/link checks, repository text
  policy, wheel/sdist build and metadata checks.
- Fresh virtualenv installation smoke test, dry-run install, `doctor --json`,
  `doctor --strict`, token/approval/config/scripted-setup/stdio smoke tests.
