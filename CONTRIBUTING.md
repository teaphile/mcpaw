# Contributing

Thanks for helping make MCPANYWHERE safer. This project exposes real machines
to AI agents, so **security is part of every change**, not a separate phase.

## Ground rules

- Never weaken a default security control without an explicit, documented
  reason and a test proving the new behaviour.
- Never add a tool that bypasses `policy.authorize()`. All tools go through
  `@guarded(...)` in `tools.py` and are declared in `capabilities.TOOL_SPECS`.
- Never log a token, a URL containing a token, or an unsanitised string.
  Use `security.sanitize_for_log` / `security.redact`.
- Never interpolate config, environment values or paths into a service unit,
  plist, cron line or shell command without the escaping helpers in
  `service.py` / `security.py`.
- Keep the honest framing: `run_command` is a shell, the denylist is a speed
  bump, and the URL is a password. Do not imply otherwise in docs or UI.
- Keep all tracked text ASCII (Devanagari is allowed only in the Hindi quick
  start). Emoji and decorative symbols are rejected by `check_text.py` and CI.
- The Python CLI owns the wordmark. Bootstrap installers print
  `[BOOTSTRAP]` steps only; never add a second banner.

## Development setup

```bash
git clone https://github.com/teaphile/mcpaw.git
cd mcpaw
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e '.[dev]'
```

Run everything locally before opening a PR:

```bash
ruff check .
python scripts/check_text.py  # ASCII + Devanagari only; one wordmark owner
bandit -q -r src -c pyproject.toml
pytest                       # 202 tests, including real uvicorn + MCP clients
python -m build
bash -n install.sh scripts/uninstall.sh
```

Tests isolate themselves from your real home directory via
`tests/conftest.py` (`MCP_ANYWHERE_HOME`, `MCP_ANYWHERE_CONFIG_DIR`, `HOME`).
**Never** remove that isolation, and never commit generated config, tokens,
logs or `__pycache__`.

## Adding a tool

1. Add a `ToolSpec` in `capabilities.py` with group, required scope,
   description and annotations. New tools receive exact token scopes.
2. Implement the method in `tools.py` decorated with `@guarded("name")`.
3. Use `self._resolve(...)` for every path; use `safe_read_bytes` /
   `safe_write_bytes` for IO; cap every loop and every output.
4. Add it to `PROFILES` where appropriate (destructive tools are opt-in).
5. Add unit tests (success, jail violation, size limit, error sanitisation)
   and an end-to-end assertion in `tests/test_protocol.py`.
6. Document it in README.md, docs/cli.md and docs/access-control.md.

## Reporting security issues

Use private advisory reporting - see [SECURITY.md](SECURITY.md). Please do not
open a public issue with exploit details.

## Pull requests

- One logical change per PR; update `CHANGELOG.md` under "Unreleased".
- Include tests and, for behaviour changes, docs.
- CI must be green on Python 3.10-3.13 across Linux, macOS and Windows.
- By contributing you agree to the [Code of Conduct](CODE_OF_CONDUCT.md) and
  that your contribution is licensed under MIT.
