#!/usr/bin/env bash
# Remove MCPANYWHERE completely: service, venv, logs, config and tokens.
#
#   curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/scripts/uninstall.sh | bash
#   # or: bash scripts/uninstall.sh
set -Eeuo pipefail

DATA="${MCP_ANYWHERE_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/mcp-anywhere}"
CONF="${MCP_ANYWHERE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/mcp-anywhere}"
MARKER='managed-by-mcp-anywhere-v[0-9]*'

echo "  MCPANYWHERE uninstall"
echo "  data    $DATA"
echo "  config  $CONF"

if [ -x "$DATA/venv/bin/mcp-anywhere" ]; then
  "$DATA/venv/bin/mcp-anywhere" uninstall --purge 2>/dev/null || true
fi

# Fallback when the virtualenv is already gone. Only touch files we created.
if command -v systemctl >/dev/null 2>&1; then
  unit="$HOME/.config/systemd/user/mcp-anywhere.service"
  if [ -f "$unit" ] && grep -Eq "$MARKER" "$unit"; then
    systemctl --user disable --now mcp-anywhere.service 2>/dev/null || true
    rm -f "$unit"
    systemctl --user daemon-reload 2>/dev/null || true
  fi
fi
plist="$HOME/Library/LaunchAgents/com.mcpanywhere.agent.plist"
if [ -f "$plist" ] && grep -Eq "$MARKER" "$plist" 2>/dev/null; then
  launchctl unload -w "$plist" 2>/dev/null || true
  rm -f "$plist"
fi
if command -v crontab >/dev/null 2>&1; then
  crontab -l 2>/dev/null | grep -Ev "$MARKER" | crontab - 2>/dev/null || true
fi

rm -f "$CONF/config.json" "$CONF/tokens.json" "$CONF/token" \
      "$DATA/state.json" "$DATA/quota.json"
rm -rf "$DATA"
rmdir "$CONF" 2>/dev/null || true
echo "  removed. (the workspace folder with your files was NOT deleted)"
