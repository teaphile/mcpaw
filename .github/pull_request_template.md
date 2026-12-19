## Summary

<!-- What changed and why? Link the issue if there is one. -->

## Security review

- [ ] This change does not weaken a default security control. If it does, the reason and a test are included below.
- [ ] No token, MCP URL, secret, unsanitised string or raw path is logged.
- [ ] New tools go through `Policy.authorize()` / `@guarded(...)` and are declared in `policy.TOOL_SPECS`.
- [ ] New paths/values used in a service unit, plist, cron line or shell command are escaped.
- [ ] Docs state any new residual risk honestly (see `docs/limitations.md`).

## Validation

- [ ] `ruff check .`
- [ ] `bandit -q -r src -c pyproject.toml`
- [ ] `pytest`
- [ ] `python -m build`
- [ ] `bash -n install.sh scripts/uninstall.sh` (if shell scripts changed)
- [ ] PowerShell syntax checked (if `.ps1` changed)

## Checklist

- [ ] Tests added/updated.
- [ ] Docs and `CHANGELOG.md` updated.
- [ ] `docs/security.md` updated if the threat model changed.
- [ ] No generated artifacts, `.pyc` files, tokens, logs or `.env` files committed.
