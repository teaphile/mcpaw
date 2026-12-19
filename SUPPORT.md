# Support

## Before asking

1. Run `mcp-anywhere doctor` (or `doctor --json` for a machine-readable
   report) - it checks ~30 conditions and prints a hint for each failure.
2. Check [docs/troubleshooting.md](docs/troubleshooting.md).
3. Check `mcp-anywhere logs -n 100` (service, tunnel and audit logs).
4. Reproduce with `mcp-anywhere up --foreground` to see live output.

## Where to ask

- **Bug reports**: [GitHub Issues](https://github.com/teaphile/mcpaw/issues/new/choose)
- **Questions / ideas**: [GitHub Discussions](https://github.com/teaphile/mcpaw/discussions)
- **Security vulnerabilities**: private advisory, see [SECURITY.md](SECURITY.md).
  Never post exploit details or your MCP URL publicly.

Please include:

```
mcp-anywhere version
mcp-anywhere doctor --json
mcp-anywhere config show      # redact anything sensitive first!
OS and Python version
tunnel provider
what you expected / what happened
```

**Never paste your token or full MCP URL into an issue, screenshot or log.**
`doctor --json` and `config show` do not contain tokens, but a pasted URL does.
If you already shared one, run `mcp-anywhere token --rotate` immediately.

## Maintainer response expectations

This is a community project. Issues are triaged on a best-effort basis;
security reports follow the timeline in [SECURITY.md](SECURITY.md).
