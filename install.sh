#!/usr/bin/env bash
# ===========================================================================
#  MCPANYWHERE - one-command installer for Linux / macOS
#
#  AUTO (default, one call - installs uv, Python, venv, package, a stable
#  tunnel when configured, service, token and prints the MCP URL; with no
#  stable provider it installs a permanent local-only service):
#
#      curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh | bash
#
#  GUIDED MANUAL (every choice explained before anything is written):
#
#      curl -fsSL .../install.sh | bash -s -- --manual
#      # or:  bash install.sh --manual
#
#  Safer alternative to piping to bash (download, read, then run):
#      curl -fsSLO https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh
#      less install.sh && bash install.sh
#
#  Run `bash install.sh --help` for every option.
#
#  The wordmark is printed exactly once, by the Python CLI, never here.
# ===========================================================================
set -Eeuo pipefail
umask 077

REPO="${MCP_ANYWHERE_REPO:-teaphile/mcpaw}"
BRANCH="${MCP_ANYWHERE_BRANCH:-main}"
VERSION="${MCP_ANYWHERE_VERSION:-}"
DATA="${MCP_ANYWHERE_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/mcp-anywhere}"
TUNNEL="${MCP_TUNNEL:-auto}"
PORT="${MCP_PORT:-8000}"
DOMAIN="${MCP_DOMAIN:-}"
TUNNEL_NAME="${MCP_TUNNEL_NAME:-}"
RESTRICT="${MCP_ALLOWED_ROOTS:-}"
PROFILE=""
APPROVALS=""
MODE="auto"
YES=0
DRY_RUN=0
NO_SERVICE=0
NO_BANNER=0
FULL_ACCESS=0
UNINSTALL=0
CHECK_ONLY=0
EXTRA_ARGS=()

# Output contract: this bootstrap NEVER renders the product wordmark. The
# Python CLI owns the single framed banner and the structured final report
# (see src/mcp_anywhere/presentation.py). This layer only reports bootstrap
# steps, so automatic and guided setups each show exactly one wordmark.
bootstrap_header() {
  [ "$NO_BANNER" -eq 1 ] && return 0
  printf '\n'
  printf '  MCPANYWHERE / BOOTSTRAP\n'
  printf '  ----------------------------------------------------------------------\n'
  printf '  Preparing a private Python runtime. The CLI prints the one wordmark\n'
  printf '  and the complete access report after this stage.\n'
  printf '\n'
}

say()  { printf '  [BOOTSTRAP] %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*" >&2; }
die()  { printf '  [ERROR] %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
MCPANYWHERE installer (Linux / macOS)

Usage: bash install.sh [options]      (or: curl -fsSL .../install.sh | bash -s -- [options])

MODE
  --auto                 one-call automatic install (default)
  --manual               guided wizard: explains every choice before applying
  --answers FILE         JSON answers for --manual (non-interactive wizard)
  --uninstall            remove service + data (delegates to scripts/uninstall.sh)
  --check                run the built-in doctor after install

SETUP (auto mode)
  --tunnel NAME          auto | none | quick | cloudflare | ngrok | tailscale
                         (auto uses a stable provider or none; never quick)
  --port N               local port (default 8000)
  --profile NAME         readonly | balanced | power | paranoid
  --approvals MODE       off | sensitive | all
  --domain HOST          reserved hostname (ngrok / cloudflare)
  --name NAME            named Cloudflare tunnel
  --restrict PATHS       colon-separated allowed roots
  --full-access          no file jail (requires --yes or --accept-risk)
  --no-service           do not register a boot/login service
  --dry-run              write config, show the plan, start nothing
  --yes                  non-interactive, accept prompts

GENERAL
  --repo OWNER/REPO      source repository (default teaphile/mcpaw)
  --branch NAME          source branch (default main)
  --version TAG          install a specific tag instead of a branch
  --no-banner            suppress the single CLI wordmark
  -h, --help             show this help

ENVIRONMENT
  MCP_ANYWHERE_HOME      data / venv / logs directory
  MCP_ANYWHERE_CONFIG_DIR  config / token directory
  MCP_TUNNEL, MCP_PORT, MCP_DOMAIN, MCP_TUNNEL_NAME, MCP_ALLOWED_ROOTS
  MCP_ANYWHERE_SHA256    expected SHA-256 of the downloaded source tarball
  MCP_UV_SHA256          expected SHA-256 of the downloaded uv archive
  NGROK_AUTHTOKEN        ngrok auth token (only used by the CLI, never logged)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --auto) MODE="auto"; shift ;;
    --manual) MODE="manual"; shift ;;
    --answers) MODE="manual"; EXTRA_ARGS+=("--answers" "$2"); shift 2 ;;
    --tunnel) TUNNEL="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --approvals) APPROVALS="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --name) TUNNEL_NAME="$2"; shift 2 ;;
    --restrict) RESTRICT="$2"; shift 2 ;;
    --full-access) FULL_ACCESS=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --yes|--accept-risk) YES=1; shift ;;
    --no-banner) NO_BANNER=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --repo) REPO="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

bootstrap_header

# -- platform ---------------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux)  UV_OS="unknown-linux-gnu" ;;
  Darwin) UV_OS="apple-darwin" ;;
  *) die "unsupported OS: $OS (use install.ps1 on Windows)" ;;
esac
case "$ARCH" in
  x86_64|amd64) UV_ARCH="x86_64" ;;
  arm64|aarch64) UV_ARCH="aarch64" ;;
  armv7l|armv6l) UV_ARCH="armv7" ;;
  *) die "unsupported CPU: $ARCH" ;;
esac
if [ "$UV_ARCH" = "armv7" ]; then UV_TARGET="armv7-unknown-linux-gnueabihf"
elif [ "$OS" = "Darwin" ]; then UV_TARGET="${UV_ARCH}-${UV_OS}"
else UV_TARGET="${UV_ARCH}-${UV_OS}"; fi

for tool in curl tar; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
say "platform     $OS / $ARCH"
say "source       github.com/$REPO"

if [ "$UNINSTALL" -eq 1 ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
  if [ -x "$DATA/venv/bin/mcp-anywhere" ]; then
    exec "$DATA/venv/bin/mcp-anywhere" uninstall --purge
  elif [ -f "$SCRIPT_DIR/scripts/uninstall.sh" ]; then
    exec bash "$SCRIPT_DIR/scripts/uninstall.sh"
  fi
  die "no installation found at $DATA"
fi

mkdir -p "$DATA/bin" "$DATA/logs" "$DATA/src"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/mcpaw-install.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

CURL=(curl --fail --silent --show-error --location --retry 3 --connect-timeout 15
      --proto '=https' --tlsv1.2 -A "mcpaw-installer/1")

sha_check() {
  local file="$1" expected="$2"
  [ -z "$expected" ] && return 0
  local actual
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$file" | cut -d' ' -f1)"
  elif command -v shasum >/dev/null 2>&1; then actual="$(shasum -a 256 "$file" | cut -d' ' -f1)"
  else warn "no sha256sum/shasum available; skipping checksum"; return 0; fi
  actual="$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')"
  expected="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  [ "$actual" = "$expected" ] || die "checksum mismatch for $file"
  say "checksum      verified"
}

# -- source -----------------------------------------------------------------
SCRIPT_FILE="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR=""
if [ -f "$SCRIPT_FILE" ]; then SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_FILE")" && pwd)"; fi
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/pyproject.toml" ] \
   && [ -d "$SCRIPT_DIR/src/mcp_anywhere" ]; then
  SRC="$SCRIPT_DIR"
  say "mode         installing from local checkout: $SRC"
else
  REF_KIND="heads"; REF="$BRANCH"
  if [ -n "$VERSION" ]; then REF_KIND="tags"; REF="$VERSION"; fi
  URL="https://github.com/$REPO/archive/refs/$REF_KIND/$REF.tar.gz"
  say "downloading  $URL"
  TARBALL="$TMP/source.tar.gz"
  "${CURL[@]}" "$URL" -o "$TARBALL" || die "download failed (check --repo / --branch)"
  sha_check "$TARBALL" "${MCP_ANYWHERE_SHA256:-}"
  SRC="$TMP/src"
  mkdir -p "$SRC"
  tar -xzf "$TARBALL" -C "$SRC" --strip-components=1 --no-same-owner \
    || die "could not extract the source archive"
  [ -f "$SRC/pyproject.toml" ] || die "the archive is not an MCPANYWHERE source tree"
fi

# -- uv (package/environment manager) --------------------------------------
if command -v uv >/dev/null 2>&1; then
  UV="$(command -v uv)"
elif [ -x "$DATA/bin/uv" ]; then
  UV="$DATA/bin/uv"
else
  say "installing   uv (private, inside $DATA/bin)"
  UV_URL="https://github.com/astral-sh/uv/releases/latest/download/uv-${UV_TARGET}.tar.gz"
  UV_TARBALL="$TMP/uv.tar.gz"
  "${CURL[@]}" "$UV_URL" -o "$UV_TARBALL" || die "could not download uv"
  sha_check "$UV_TARBALL" "${MCP_UV_SHA256:-}"
  tar -xzf "$UV_TARBALL" -C "$TMP" --strip-components=1 --no-same-owner \
    || die "could not extract uv"
  install -m 0755 "$TMP/uv" "$DATA/bin/uv"
  UV="$DATA/bin/uv"
fi
say "uv           $UV"

# -- virtualenv + package ---------------------------------------------------
VENV="$DATA/venv"
if [ ! -x "$VENV/bin/python" ]; then
  say "creating     private Python virtualenv"
  "$UV" python install --quiet 3.12 >/dev/null 2>&1 || true
  "$UV" venv "$VENV" --python 3.12 >/dev/null 2>&1 \
    || "$UV" venv "$VENV" >/dev/null 2>&1 \
    || die "could not create a virtualenv (Python 3.10+ is required)"
fi
say "installing   mcp-anywhere into $VENV"
"$UV" pip install --python "$VENV/bin/python" --quiet --upgrade "$SRC" \
  || die "package installation failed"
CLI="$VENV/bin/mcp-anywhere"
[ -x "$CLI" ] || die "mcp-anywhere entry point was not created"

# -- configure / start ------------------------------------------------------
if [ "$MODE" = "manual" ]; then
  say "handing off to Python CLI (GUIDED SETUP)"
  WIZ=(setup)
  if [ "${#EXTRA_ARGS[@]}" -gt 0 ]; then WIZ+=("${EXTRA_ARGS[@]}"); fi
  if [ "$DRY_RUN" -eq 1 ]; then WIZ+=(--dry-run); fi
  if [ "$NO_BANNER" -eq 1 ]; then WIZ+=(--no-banner); fi
  exec "$CLI" "${WIZ[@]}"
fi

ARGS=(install --tunnel "$TUNNEL" --port "$PORT")
if [ -n "$PROFILE" ]; then ARGS+=(--profile "$PROFILE"); fi
if [ -n "$APPROVALS" ]; then ARGS+=(--approvals "$APPROVALS"); fi
if [ -n "$DOMAIN" ]; then ARGS+=(--domain "$DOMAIN"); fi
if [ -n "$TUNNEL_NAME" ]; then ARGS+=(--name "$TUNNEL_NAME"); fi
if [ -n "$RESTRICT" ]; then ARGS+=(--restrict "$RESTRICT"); fi
if [ "$FULL_ACCESS" -eq 1 ]; then ARGS+=(--full-access); fi
if [ "$NO_SERVICE" -eq 1 ]; then ARGS+=(--no-service); fi
if [ "$DRY_RUN" -eq 1 ]; then ARGS+=(--dry-run); fi
if [ "$YES" -eq 1 ]; then ARGS+=(--yes --accept-risk); fi
if [ "$NO_BANNER" -eq 1 ]; then ARGS+=(--no-banner); fi

say "handing off to Python CLI (AUTOMATIC INSTALL, one call)"
"$CLI" "${ARGS[@]}"

if [ "$CHECK_ONLY" -eq 1 ]; then
  say "running diagnostics"
  "$CLI" doctor || warn "doctor reported issues (see above)"
fi
