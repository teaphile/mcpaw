"""Command line interface.

Two installation paths
----------------------
``install``  one call / one click: detects the platform, installs a service,
             mints a token, starts a supervised tunnel and prints the URL.
``setup``    a guided manual wizard that explains every choice (what gets
             installed, what access is granted, what leaves the machine) before
             applying anything. Scriptable with ``--answers answers.json``.

Runtime access control lives in ``access`` / ``approvals`` / ``token`` / ``config``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import config, doctor, presentation, service
from ._version import __version__
from .approvals import ApprovalQueue
from .audit import AuditLogger
from .capabilities import ALL_TOOLS, TOOL_SPECS
from .middleware import AllowedHosts
from .policy import Policy
from .presentation import print_banner
from .secrets import TokenStore
from .security import validate_public_url
from .tunnel import PROVIDER_NOTES, Tunnel, detect_provider, prepare_ngrok_credentials

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _mask(token: str) -> str:
    return f"{token[:4]}...{token[-4:]}" if len(token) > 12 else "****"


def _port_busy(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        return sock.connect_ex((host, port)) == 0


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_our_process(pid: int) -> bool:
    """Guard against killing an unrelated process after PID reuse."""
    try:
        if sys.platform.startswith("linux"):
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ")
            return b"mcp_anywhere" in cmdline or b"mcp-anywhere" in cmdline
        if sys.platform == "darwin":
            out = subprocess.run(["ps", "-p", str(pid), "-o", "command="],
                                 capture_output=True, text=True, timeout=5).stdout
            return "mcp_anywhere" in out or "mcp-anywhere" in out
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def _stop_pid(pid, force: bool = False) -> None:
    if not pid:
        return
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    if not _alive(pid):
        return
    if not force and not _is_our_process(pid):
        print(f"! not signalling pid {pid}: it is not an mcp-anywhere process")
        return
    try:
        os.kill(pid, 15)
    except OSError:
        pass


def _base_url(cfg: dict) -> str:
    state = config.read_state()
    raw = state.get("url") or f"http://127.0.0.1:{cfg['port']}"
    try:
        return validate_public_url(raw).rstrip("/")
    except ValueError as exc:
        print(f"! ignoring invalid state URL ({exc}); using loopback", file=sys.stderr)
        return f"http://127.0.0.1:{cfg['port']}"


def _public_urls(cfg: dict, token: str) -> tuple[str, str, str]:
    base = _base_url(cfg)
    return base, f"{base}/t/{token}/mcp", f"{base}/t/{token}/sse"


def _print_connection(cfg: dict, token: str) -> None:
    base, http_url, sse_url = _public_urls(cfg, token)
    presentation.section("CONNECTION DETAILS")
    presentation.kv("base url", base)
    presentation.kv("mcp url", http_url)
    presentation.kv("sse url", sse_url)
    presentation.kv("token", f"{_mask(token)}  (full: mcp-anywhere token --show)")
    presentation.kv("logs", config.logs_dir())
    presentation.section("CLIENT SETUP")
    presentation.kv("ChatGPT", "Settings -> Connectors -> Add custom connector")
    presentation.note("URL = the MCP URL above, Authentication = None")
    presentation.kv("Claude/Cursor", "use the SSE URL, or: mcp-anywhere stdio")
    presentation.status("warn", "The URL IS the password. Do not paste it in public.")


def _print_access_summary(cfg: dict) -> None:
    policy = Policy(cfg)
    summary = policy.summary()
    presentation.section("ACCESS GRANTED TO THE AGENT")
    presentation.kv("profile", summary["profile"])
    presentation.kv("file roots", ", ".join(summary["allowed_roots"]))
    presentation.kv("denied roots", ", ".join(summary["denied_roots"]) or "(none)")
    presentation.kv("shell", "ENABLED - bypasses the file jail" if summary["shell"]
                    else "disabled")
    presentation.kv("read-only", summary["read_only"])
    presentation.kv("approvals", summary["approval_mode"])
    presentation.kv("command policy", summary["command_policy"])
    presentation.kv("tools", ", ".join(summary["enabled_tools"]))
    presentation.kv("rate / quota", f"{summary['rate_limit_per_min']}/min | "
                    f"{summary['quota_per_hour'] or 'unlimited'}/hour")
    presentation.note("See 'mcp-anywhere access show' and docs/security.md.")
    presentation.note("Change anything later with 'mcp-anywhere access ...'.")


def _audit(cfg: dict) -> AuditLogger:
    return AuditLogger.from_config(cfg)


def _parse_config_list(key: str, value: str) -> list[str]:
    """Parse a list value for ``config set`` without breaking URL-like entries.

    Paths are pathsep-separated (``:`` on POSIX, ``;`` on Windows). Origins,
    host patterns and command strings can legitimately contain ``:`` and are
    therefore treated as a single entry; a JSON array sets several at once.
    """
    raw = value.strip()
    ipv6_literal = bool(re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::\*|:\d{1,5})?", raw))
    looks_like_json_array = bool(re.match(r"^\[\s*(?:\"|\])", raw))
    if raw.startswith("[") and not ipv6_literal:
        if not looks_like_json_array:
            raise SystemExit(f"invalid list for {key}: use a JSON array of strings")
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise SystemExit(f"invalid JSON list for {key}: {exc}") from exc
        if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
            raise SystemExit(f"{key} expects a JSON array of strings")
        return config._as_str_list(parsed, key)
    single_value_keys = {
        "allowed_hosts", "allowed_origins", "tools.allow", "tools.deny",
        "approvals.tools", "command_policy.allow", "command_policy.deny",
    }
    if key in single_value_keys or "://" in raw or raw.startswith("[") or raw.endswith(":*"):
        return config._as_str_list([raw], key)
    return config._as_str_list([p for p in raw.split(os.pathsep) if p], key)


# ---------------------------------------------------------------------------
# Shared installation engine
# ---------------------------------------------------------------------------


def _start_detached() -> str:
    log = config.logs_dir() / "service.log"
    handle = open(log, "ab")  # noqa: SIM115 - intentionally kept open for the child
    kwargs: dict[str, Any] = {
        "stdout": handle,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP
                                   | subprocess.DETACHED_PROCESS)
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen([sys.executable, "-m", "mcp_anywhere", "up", "--foreground"],
                     **kwargs)
    return f"started detached (no service manager), log: {log}"


def _perform_install(cfg: dict, *, no_service: bool = False, dry_run: bool = False,
                     wait: int = 180, quiet: bool = False) -> int:
    config.save_config(cfg)
    _audit(cfg).config_change("install", profile=cfg["profile"],
                              provider=cfg["tunnel"]["provider"])
    scopes = Policy(cfg).enabled_tools()
    store = TokenStore(primary_scopes=scopes)
    store.set_primary_scopes(scopes)
    token = store.primary_value()

    if dry_run:
        presentation.section("DRY RUN - PLANNED CONFIGURATION")
        presentation.note("nothing was started; the service was not touched")
        print(json.dumps(cfg, indent=2, sort_keys=True))
        return 0

    if cfg["tunnel"]["provider"] == "ngrok":
        # User services do not inherit the installer shell's environment. Write
        # the authtoken to a private 0600 ngrok config once, so the service can
        # start unattended without ever putting the secret on a command line.
        try:
            prepare_ngrok_credentials()
        except (OSError, ValueError, RuntimeError) as exc:
            raise SystemExit(f"could not prepare ngrok credentials: {exc}") from exc

    if _port_busy(cfg["host"], cfg["port"]):
        state = config.read_state()
        ours = (state.get("port") == cfg["port"] and state.get("pid")
                and _alive(int(state["pid"])) and _is_our_process(int(state["pid"])))
        if ours or service.status()["installed"]:
            print("  stopping the running instance to apply the new settings")
            service.stop()
            _stop_pid(state.get("pid"))
            for _ in range(30):
                if not _port_busy(cfg["host"], cfg["port"]):
                    break
                time.sleep(0.5)
        if _port_busy(cfg["host"], cfg["port"]):
            raise SystemExit(
                f"port {cfg['port']} is in use by another program. "
                f"Free it or pass --port <n>."
            )

    config.state_path().unlink(missing_ok=True)

    if no_service:
        message = _start_detached()
    else:
        try:
            message = service.install()
            service.restart()
        except Exception as exc:
            presentation.status("warn", f"service install failed ({exc}); "
                                        "starting detached instead")
            message = _start_detached()

    presentation.section("INSTALLATION RESULT")
    presentation.kv("service", message)
    presentation.kv("tunnel", f"{cfg['tunnel']['provider']} - "
                    f"{PROVIDER_NOTES.get(cfg['tunnel']['provider'], '')}")
    if cfg["tunnel"]["provider"] not in ("none",):
        presentation.status("info", "waiting for the public URL "
                            "(first run may download a tunnel binary)...")

    deadline = time.time() + max(10, wait)
    url = ""
    while time.time() < deadline:
        state = config.read_state()
        if state.get("url"):
            url = state["url"]
            if state.get("pid") and _alive(int(state["pid"])):
                break
        if not quiet:
            print(".", end="", flush=True)
        time.sleep(2)
    print()
    if not url:
        presentation.status("warn", "no URL yet. Check: mcp-anywhere logs / "
                            "mcp-anywhere doctor")
        return 1

    _print_connection(cfg, token)
    _print_access_summary(cfg)
    if cfg["tunnel"]["provider"] == "quick":
        presentation.callout("EPHEMERAL TUNNEL", [
            "quick tunnels get a NEW hostname on every restart.",
            "For a permanent MCP URL use --tunnel tailscale (recommended),",
            "--tunnel ngrok, or --tunnel cloudflare. See docs/tunnels.md.",
        ])
    presentation.section("NEXT COMMANDS")
    presentation.note("mcp-anywhere status | doctor | access show | logs")
    return 0


def _pick_tunnel(requested: str) -> tuple[str, str]:
    if requested != "auto":
        return requested, "requested explicitly"
    provider, reason = detect_provider()
    return provider, reason


# ---------------------------------------------------------------------------
# install (one-click auto)
# ---------------------------------------------------------------------------


def cmd_install(args) -> None:
    if not args.no_banner:
        print_banner(__version__, phase="AUTOMATIC INSTALL")
        presentation.section("HOW THIS INSTALL WORKS")
        presentation.note("one call: private runtime, policy, token, service, URL")
        presentation.note("choice-by-choice alternative: mcp-anywhere setup")
    cfg = config.load_config(strict=False)
    if args.profile:
        cfg = config.apply_profile(args.profile, cfg)
    cfg["port"] = args.port or cfg["port"]
    cfg["host"] = "127.0.0.1"
    provider, reason = _pick_tunnel(args.tunnel)
    cfg["tunnel"] = {
        "provider": provider,
        "domain": args.domain or "",
        "name": args.name or "",
    }
    if args.approvals:
        cfg["approvals"]["mode"] = args.approvals

    if args.restrict:
        cfg["allowed_roots"] = [p for p in args.restrict.split(os.pathsep) if p]
    elif args.full_access:
        cfg["allowed_roots"] = []
        cfg["denied_roots"] = []
    elif not cfg["allowed_roots"] or cfg["allowed_roots"] == ["~"]:
        # Fresh installs get a dedicated workspace, not the whole home
        # directory. An explicitly configured root list is preserved.
        workspace = config.workspace_dir()
        workspace.mkdir(parents=True, exist_ok=True)
        cfg["allowed_roots"] = [str(workspace)]
        cfg["denied_roots"] = list(dict.fromkeys(cfg["denied_roots"] + [
            "~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.docker",
        ]))
        # The capability profile is unchanged: the workspace is the default
        # *data* jail, not a different set of tools.
    presentation.section("PREFLIGHT / ACCESS REVIEW")
    presentation.kv("platform", f"{sys.platform} | python {sys.version.split()[0]}")
    presentation.kv("tunnel", f"{provider} ({reason})")
    presentation.kv("profile", f"{cfg['profile']} - "
                    f"{config.profile_summary(cfg['profile'])}")
    presentation.kv("file roots", ", ".join(cfg["allowed_roots"]) or "UNRESTRICTED")
    presentation.kv("token scopes", ", ".join(Policy(cfg).enabled_tools()))
    if cfg["allow_shell"]:
        presentation.callout("SHELL IS NOT A SANDBOX", [
            "run_command is a shell as your user account.",
            "It is NOT confined by the file jail.",
            "Disable it with: mcp-anywhere access shell off",
        ])
    if args.full_access and not args.accept_risk and not args.yes:
        answer = input("  Full filesystem access + shell. Type YES to accept the risk: ")
        if answer.strip() != "YES":
            raise SystemExit("aborted")
    cfg = config.validate_config(cfg)
    code = _perform_install(cfg, no_service=args.no_service,
                            dry_run=args.dry_run, wait=args.wait, quiet=args.yes)
    if code:
        raise SystemExit(code)


# ---------------------------------------------------------------------------
# setup (guided manual)
# ---------------------------------------------------------------------------

WIZARD_QUESTIONS: list[dict] = [
    {
        "key": "exposure", "title": "Where should the MCP server be reachable?",
        "options": [
            ("local", "This machine only (127.0.0.1)",
             "No tunnel, no inbound internet access, no data leaves the machine. "
             "Use with Claude Desktop / Cursor / `mcp-anywhere stdio`."),
            ("internet", "Public HTTPS URL (for ChatGPT and remote clients)",
             "A tunnel exposes the port to the internet. Anyone with the URL can "
             "call the tools. TLS terminates at your tunnel provider."),
        ], "default": "local",
    },
    {
        "key": "provider", "title": "Which tunnel provider should give you a URL?",
        "options": [
            ("tailscale", "Tailscale Funnel - permanent, no domain needed",
             "Needs a free Tailscale account already logged in. Stable "
             "https://<machine>.<tailnet>.ts.net. Recommended."),
            ("cloudflare", "Cloudflare named tunnel - permanent, your domain",
             "Needs `cloudflared tunnel login/create/route dns` once and a domain "
             "on Cloudflare. No interstitial, no bandwidth cap."),
            ("ngrok", "ngrok - permanent with a reserved domain",
             "Needs NGROK_AUTHTOKEN and a reserved domain in MCP_DOMAIN."),
            ("quick", "Cloudflare quick tunnel - EPHEMERAL",
             "No account needed, but the hostname CHANGES on every restart. "
             "Testing only; auto-detect never chooses it. Your connector will "
             "break after a reboot."),
        ], "default": "tailscale",
    },
    {
        "key": "profile", "title": "How much capability should the agent have?",
        "options": [
            ("readonly", "Read-only (safest)",
             "read_file, list_dir, stat_path, hash_file, search_files, server_info. "
             "No writes, no shell. Cannot modify the machine."),
            ("balanced", "Balanced (recommended)",
             "Read + write files and run shell commands. Destructive file tools "
             "(delete/copy/move) are disabled. No interactive approval."),
            ("power", "Power user (maximum capability)",
             "Every tool enabled, including delete_path, copy_path, move_path. "
             "No approval. Only choose this on a disposable machine."),
            ("paranoid", "Paranoid (human approves everything)",
             "Every call waits for `mcp-anywhere approve <id>`. Commands are "
             "restricted to an allowlist. Hourly quota and a tight rate limit."),
        ], "default": "balanced",
    },
    {
        "key": "roots", "title": "Which directories may the FILE tools touch?",
        "options": [
            ("workspace", "A dedicated workspace folder (recommended)",
             "~/mcp-anywhere-workspace. The agent's file tools are jailed here; "
             "commands still run as your user."),
            ("home", "My whole home directory",
             "Convenient but the agent can read personal files, browser data "
             "and project secrets through the file tools."),
            ("custom", "I will type my own paths",
             "Colon-separated list, e.g. /srv/project:/tmp. Symlinks are "
             "resolved before the check."),
            ("full", "Unrestricted (any path)",
             "DANGEROUS: file tools can read /etc, SSH keys and the token store "
             "is the only thing we still protect."),
        ], "default": "workspace",
    },
    {
        "key": "shell", "title": "Allow the agent to run shell commands?",
        "options": [
            ("no", "No shell - real confinement",
             "run_command disappears entirely. This is the only way to truly "
             "limit the agent to the directories above."),
            ("yes", "Yes - full shell as my user account",
             "Can install packages, use git/docker, read ANY file and reach the "
             "network. The path jail does NOT apply to a shell. Denylist and "
             "audit log are speed bumps, not a sandbox."),
        ], "default": "yes",
    },
    {
        "key": "approvals", "title": "Require a human click before risky actions?",
        "options": [
            ("off", "No approval (unattended connectors work)",
             "ChatGPT and other remote clients can act without you present."),
            ("sensitive", "Approve writes and shell commands",
             "Calls block until `mcp-anywhere approve <id>` on this machine. "
             "Remote connectors will time out if nobody is here."),
            ("all", "Approve EVERY tool call",
             "Maximum control, unusable for unattended automation."),
        ], "default": "off",
    },
    {
        "key": "auth", "title": "How should clients authenticate?",
        "options": [
            ("both", "URL token AND Bearer header (recommended)",
             "ChatGPT needs the token in the URL path; local clients can use "
             "Authorization: Bearer <token> instead. URL appears in logs/history."),
            ("bearer", "Bearer header only (no token in the URL)",
             "Safer against URL leaks, but ChatGPT custom connectors cannot "
             "send a static header, so they will not work."),
            ("path", "URL path token only",
             "Simplest for ChatGPT. Anyone who sees the URL has full access."),
        ], "default": "both",
    },
    {
        "key": "policy", "title": "Which command policy should apply?",
        "options": [
            ("denylist", "Denylist (block known catastrophes)",
             "Blocks rm -rf /, mkfs, dd to disks, curl|sh, fork bombs, reboot. "
             "Best effort only - easily bypassed by a determined agent."),
            ("allowlist", "Allowlist (only listed commands may run)",
             "Real restriction. Add commands with `access allow-command`."),
            ("off", "No filtering",
             "Not recommended. Only for a disposable, isolated machine."),
        ], "default": "denylist",
    },
    {
        "key": "persist", "title": "Start automatically after reboot / login?",
        "options": [
            ("yes", "Yes - install a user-level service",
             "systemd --user + linger on Linux, LaunchAgent on macOS, Scheduled "
             "Task on Windows. No root required. Survives reboots."),
            ("no", "No - start it manually each time",
             "Nothing is registered with the OS. Use `mcp-anywhere up`."),
        ], "default": "yes",
    },
]


def _ask(question: dict, answers: dict, scripted: bool) -> str:
    print(f"\n  {question['title']}")
    for index, (_value, label, explanation) in enumerate(question["options"], 1):
        print(f"    {index}. {label}")
        print(f"       -> {explanation}")
    default = question["default"]
    if scripted:
        chosen = str(answers.get(question["key"], default))
        valid = {value for value, _, _ in question["options"]}
        if chosen not in valid:
            raise SystemExit(f"invalid answer for {question['key']}: {chosen}")
        print(f"    [answer] {chosen}")
        return chosen
    while True:
        raw = input(f"    Choice [default {default}]: ").strip()
        if not raw:
            return default
        if raw.isdigit() and 1 <= int(raw) <= len(question["options"]):
            return question["options"][int(raw) - 1][0]
        if raw in {value for value, _, _ in question["options"]}:
            return raw
        print("    Please enter a number or the option's short name.")


def cmd_setup(args) -> None:
    if not args.no_banner:
        print_banner(__version__, phase="GUIDED SETUP")
    presentation.section("MANUAL / GUIDED SETUP")
    presentation.note("Every choice states what it installs, what it grants,")
    presentation.note("what leaves your machine and what risk remains.")
    presentation.note("Nothing is written until you confirm at the end.")
    answers: dict = {}
    if args.answers:
        try:
            answers = json.loads(Path(args.answers).read_text("utf-8"))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"cannot read --answers: {exc}") from exc
        if not isinstance(answers, dict):
            raise SystemExit("--answers must contain a JSON object")
    scripted = bool(args.answers) or args.non_interactive
    picked: dict[str, str] = {}
    for question in WIZARD_QUESTIONS:
        if question["key"] == "exposure":
            picked["exposure"] = _ask(question, answers, scripted)
            continue
        if question["key"] == "provider" and picked["exposure"] == "local":
            # No tunnel is needed: do not ask for a provider.
            picked["provider"] = "none"
            continue
        picked[question["key"]] = _ask(question, answers, scripted)

    print("\n  A few specifics (Enter = default)")
    port = int(answers.get("port") or 8000) if scripted else int(
        input("    Local port [8000]: ").strip() or 8000)
    domain = str(answers.get("domain", "")) if scripted else input(
        "    Reserved domain for ngrok/cloudflare (blank if none): ").strip()
    name = str(answers.get("name", "")) if scripted else input(
        "    Named Cloudflare tunnel name (blank if none): ").strip()
    custom_roots = str(answers.get("roots_paths", "")) if scripted else (
        input("    Custom roots, colon-separated: ").strip()
        if picked["roots"] == "custom" else "")
    protect = str(answers.get("protect_credentials", "yes")) if scripted else (
        input("    Block ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.docker? [yes]: ").strip()
        or "yes")

    cfg = config.apply_profile(picked["profile"], {})
    cfg["port"] = port
    cfg["host"] = "127.0.0.1"
    provider = "none" if picked["exposure"] == "local" else picked["provider"]
    cfg["tunnel"] = {"provider": provider, "domain": domain, "name": name}

    if picked["roots"] == "workspace":
        # Do not create anything before the operator has confirmed the summary.
        cfg["allowed_roots"] = [str(config.workspace_dir())]
    elif picked["roots"] == "home":
        cfg["allowed_roots"] = [str(Path.home())]
    elif picked["roots"] == "custom":
        cfg["allowed_roots"] = [p for p in custom_roots.split(os.pathsep) if p]
    else:
        cfg["allowed_roots"] = []
    if str(protect).lower() in ("yes", "1", "true", "on"):
        cfg["denied_roots"] = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.docker"]

    cfg["allow_shell"] = picked["shell"] == "yes"
    if not cfg["allow_shell"]:
        cfg["tools"]["deny"] = list(dict.fromkeys(cfg["tools"]["deny"] + ["run_command"]))
    cfg["approvals"]["mode"] = picked["approvals"]
    cfg["auth"] = {
        "allow_path_token": picked["auth"] in ("both", "path"),
        "allow_bearer": picked["auth"] in ("both", "bearer"),
        "min_token_length": 16,
        "max_failed_per_min": 30,
    }
    cfg["command_policy"]["mode"] = picked["policy"]
    cfg["profile"] = "custom"
    cfg = config.validate_config(cfg)

    presentation.section("SUMMARY - read this before continuing")
    presentation.kv("Installed", f"Python package + venv (already present), "
                    f"user service: {picked['persist']}")
    presentation.kv("Network", f"{picked['exposure']} via {provider}"
                    + (" (TLS at your provider)" if provider != "none" else ""))
    presentation.kv("Data leaving", "tool arguments, file contents and command output")
    presentation.note("only to the MCP client you connect. No telemetry.")
    presentation.kv("Agent access", ", ".join(Policy(cfg).enabled_tools()))
    presentation.kv("Token scopes", ", ".join(Policy(cfg).enabled_tools()))
    presentation.kv("File jail", ", ".join(cfg["allowed_roots"]) or "UNRESTRICTED")
    presentation.kv("Shell", "ON - bypasses the jail" if cfg["allow_shell"] else "OFF")
    presentation.kv("Approvals", cfg["approvals"]["mode"])
    presentation.kv("Persistence", "OS user service, starts at boot/login"
                    if picked["persist"] == "yes" else "manual")
    presentation.kv("Token", f"256-bit, stored 0600 in {config.config_dir()}")
    presentation.callout("NOT protected", [
        "a leaked URL, a malicious/compromised MCP client,",
        "prompt injection, your tunnel provider, or a shell",
        "command that reads outside the file jail.",
    ], kind="warn")
    if not scripted:
        if input("\n  Type YES to apply this configuration: ").strip() != "YES":
            raise SystemExit("aborted - nothing was changed")
    else:
        print("\n  [--answers / --non-interactive] applying without a prompt")

    if picked["roots"] == "workspace":
        try:
            config.workspace_dir().mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SystemExit(f"could not create the workspace: {exc}") from exc
    code = _perform_install(
        cfg, no_service=picked["persist"] == "no",
        dry_run=args.dry_run, wait=args.wait, quiet=scripted,
    )
    if code:
        raise SystemExit(code)


# ---------------------------------------------------------------------------
# up / down / restart / status / url / logs / stdio
# ---------------------------------------------------------------------------


def cmd_up(args) -> None:
    cfg = config.load_config()
    store = TokenStore()
    audit = _audit(cfg)
    allowed = AllowedHosts(config.default_allowed_hosts(cfg))
    stop_event = threading.Event()
    previous = config.read_state()
    queue = ApprovalQueue()

    def on_url(url: str) -> None:
        allowed.add_from_url(url)
        config.write_state({
            "url": url,
            "pid": os.getpid(),
            "port": cfg["port"],
            "provider": cfg["tunnel"]["provider"],
            "version": __version__,
            "started": previous.get("started") or time.time(),
        })
        if args.foreground:
            presentation.status("info", f"public URL: {url}")

    tunnel = Tunnel(cfg, on_url=on_url)
    thread = threading.Thread(target=tunnel.supervise, args=(stop_event,),
                              name="tunnel", daemon=True)
    thread.start()
    if not args.foreground:
        presentation.compact_header("RUNTIME", __version__)
        presentation.status("info", "server starting; run mcp-anywhere status for URLs")
    try:
        from .server import serve
        serve(cfg, store, allowed_hosts=allowed, audit=audit)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        tunnel.stop()
        queue.deny_all_pending()
        config.write_state({})


def cmd_down(_args) -> None:
    state = config.read_state()
    service.stop()
    _stop_pid(state.get("pid"))
    config.state_path().unlink(missing_ok=True)
    presentation.status("ok", "stopped")


def cmd_restart(_args) -> None:
    if service.status()["installed"]:
        service.restart()
        presentation.status("ok", "restarted service")
    else:
        presentation.status("warn", "no service installed; run `mcp-anywhere install`")


def cmd_status(_args) -> None:
    cfg = config.load_config(strict=False)
    store = TokenStore()
    token = store.primary_value()
    state = config.read_state()
    svc = service.status()
    presentation.compact_header("STATUS", __version__)
    presentation.section("RUNTIME")
    presentation.kv("config", config.config_path())
    presentation.kv("service", f"{svc['detail']} ({svc['manager']})")
    presentation.kv("pid", state.get("pid", "-"))
    presentation.kv("listen", f"{cfg['host']}:{cfg['port']} "
                    f"({'listening' if _port_busy('127.0.0.1', cfg['port']) else 'closed'})")
    presentation.kv("token", _mask(token))
    if state.get("url"):
        _, http_url, _ = _public_urls(cfg, token)
        presentation.kv("MCP URL", http_url)
    else:
        presentation.kv("MCP URL", "not up")
    _print_access_summary(cfg)


def cmd_url(_args) -> None:
    cfg = config.load_config(strict=False)
    token = TokenStore().primary_value()
    print(_public_urls(cfg, token)[1])


def cmd_logs(args) -> None:
    for name in ("service.log", "tunnel.log", "audit.log"):
        path = config.logs_dir() / name
        if not path.exists():
            continue
        presentation.section(name.upper())
        try:
            lines = path.read_text("utf-8", "replace").splitlines()[-args.lines:]
        except OSError as exc:
            lines = [f"cannot read: {exc}"]
        print("\n".join(lines) or "(empty)")
        print()


def cmd_audit(args) -> None:
    from .audit import verify_chain

    path = config.audit_path()
    if args.verify:
        report = verify_chain(path)
        print(json.dumps(report, indent=2, sort_keys=True))
        if not report["ok"]:
            raise SystemExit(1)
        return
    size = path.stat().st_size if path.exists() else 0
    presentation.section("AUDIT LOG")
    presentation.kv("path", str(path))
    presentation.kv("size", f"{size} bytes")
    presentation.kv("verify", "mcp-anywhere audit --verify "
                              "(exit 1 on tampering)")


def cmd_stdio(_args) -> None:
    from .server import serve_stdio
    serve_stdio(config.load_config())


def cmd_banner(_args) -> None:
    print_banner(__version__, phase="BRAND PREVIEW")


def cmd_version(_args) -> None:
    print(f"mcp-anywhere {__version__} | python {sys.version.split()[0]} | {sys.platform}")


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


def cmd_doctor(args) -> None:
    cfg = config.load_config(strict=False)
    store = TokenStore()
    checks = doctor.run_checks(cfg, store, config.read_state(), _port_busy, _alive)
    if args.json:
        print(doctor.to_json(checks))
    else:
        print(doctor.format_checks(checks))
        print()
    failures = sum(c.status == doctor.FAIL for c in checks)
    warnings = sum(c.status == doctor.WARN for c in checks)
    if failures or (args.strict and warnings):
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# token
# ---------------------------------------------------------------------------


def cmd_token(args) -> None:
    cfg = config.load_config(strict=False)
    store = TokenStore()
    audit = _audit(cfg)
    if args.list:
        presentation.section("TOKEN REGISTRY")
        print(f"  {'ID':<16}{'NAME':<22}{'SCOPES':<24}{'STATUS':<12}CREATED")
        for record in store.list():
            status = ("revoked" if record.revoked else
                      "expired" if not record.active else
                      "primary" if record.primary else "active")
            created = time.strftime("%Y-%m-%d", time.localtime(record.created or 0))
            print(f"  {record.id:<16}{record.name[:21]:<22}"
                  f"{','.join(record.scopes)[:23]:<24}{status:<12}{created}")
        presentation.note("primary tokens use exact tool scopes; "
                          "secondary tokens default to read")
        return
    if args.create:
        ttl = args.ttl or None
        record, value = store.create(args.create, args.scope or ["read"], ttl)
        audit.security("created", "token", actor=record.id,
                       scopes=",".join(record.scopes))
        presentation.section("TOKEN CREATED")
        presentation.status("ok", f"created {record.id} - shown ONCE, store it now:")
        print(f"  {value}")
        if "*" in record.scopes:
            presentation.status("warn", "wildcard scope granted; prefer exact tool names")
        return
    if args.sync_scopes:
        scopes = Policy(cfg).enabled_tools()
        changed = store.set_primary_scopes(scopes)
        audit.security("updated", "token", detail="primary scopes synchronized",
                       scopes=",".join(scopes))
        presentation.status("ok", "primary token scopes "
                            + ("updated" if changed else "already in sync"))
        presentation.kv("scopes", ", ".join(scopes))
        presentation.note("restart to apply to a running server: mcp-anywhere restart")
        return
    if args.revoke:
        if store.revoke(args.revoke):
            audit.security("revoked", "token", actor=args.revoke)
            presentation.status("ok", f"revoked {args.revoke}")
        else:
            raise SystemExit(f"no such token: {args.revoke}")
        return
    if args.rotate:
        scopes = Policy(cfg).enabled_tools()
        _, token = store.rotate(scopes=scopes)
        audit.security("rotated", "token", detail="all previous tokens revoked",
                       scopes=",".join(scopes))
        presentation.section("TOKEN ROTATED")
        presentation.kv("new token", token)
        presentation.kv("new MCP URL", _public_urls(cfg, token)[1])
        presentation.kv("scopes", ", ".join(scopes))
        presentation.note("update your connector URL, then: mcp-anywhere restart")
        return
    token = store.primary_value()
    print(token if args.show else _mask(token))


# ---------------------------------------------------------------------------
# access - runtime, manual control over exactly what the agent may do
# ---------------------------------------------------------------------------


def _group_tools(target: str) -> list[str]:
    if target in ALL_TOOLS:
        return [target]
    return [name for name, spec in TOOL_SPECS.items() if spec.group == target]


def cmd_access(args) -> None:
    cfg = config.load_config()
    action = args.access_action

    if action == "show":
        policy = Policy(cfg)
        presentation.compact_header("ACCESS CONTROL", __version__)
        presentation.section("POSTURE")
        presentation.kv("profile", f"{cfg['profile']}   "
                        f"({config.profile_summary(cfg['profile'])})")
        presentation.kv("roots allowed", ", ".join(cfg["allowed_roots"]) or "(unrestricted)")
        presentation.kv("roots denied", ", ".join(cfg["denied_roots"]) or "(none)")
        presentation.kv("shell", f"{cfg['allow_shell']}  read_only={cfg['read_only']}")
        presentation.kv("approvals", f"{cfg['approvals']['mode']}  "
                        f"command_policy={cfg['command_policy']['mode']}")
        presentation.kv("rate / quota", f"{cfg['rate_limit_per_min']}/min | "
                        f"{cfg['quota']['max_calls_per_hour']}/hour | "
                        f"body={cfg['max_body_bytes']} bytes")
        presentation.section("TOOL MATRIX")
        print(f"  {'TOOL':<20}{'GROUP':<9}{'SCOPE':<9}ENABLED")
        for name, group, scope, enabled in policy.access_matrix():
            print(f"  {name:<20}{group:<9}{scope:<9}{'yes' if enabled else 'NO'}")
        presentation.note("change: mcp-anywhere access grant|revoke|shell|readonly|"
                          "approvals|policy|root|profile ...")
        presentation.note("primary token scopes follow this matrix; use "
                          "mcp-anywhere token --sync-scopes after manual edits")
        return

    def mutate(fn) -> None:
        updated = config.update_config(fn, mark_custom=(action != "profile"))
        _audit(updated).config_change("access", action=action,
                                       detail=str(getattr(args, "target", ""))[:120])
        scopes = Policy(updated).enabled_tools()
        TokenStore().set_primary_scopes(scopes)
        presentation.status("ok", f"updated. active tools: {', '.join(scopes)}")
        presentation.note("primary token scopes synchronized")
        presentation.note("restart to apply to a running server: mcp-anywhere restart")

    if action == "grant":
        targets = _group_tools(args.target)
        if not targets:
            raise SystemExit(f"unknown tool or group: {args.target}")

        def change(c):
            if c["tools"]["allow"]:
                c["tools"]["allow"] = list(dict.fromkeys(c["tools"]["allow"] + targets))
            c["tools"]["deny"] = [t for t in c["tools"]["deny"] if t not in targets]
            if "run_command" in targets:
                c["allow_shell"] = True
                c["read_only"] = False
            # Granting a destructive/write tool is an explicit opt-in, so it
            # must also clear read-only mode or the grant would be a no-op.
            if any(TOOL_SPECS.get(t) and TOOL_SPECS[t].destructive
                   for t in targets):
                c["read_only"] = False
        mutate(change)
    elif action == "revoke":
        targets = _group_tools(args.target)
        if not targets:
            raise SystemExit(f"unknown tool or group: {args.target}")

        def change(c):
            if c["tools"]["allow"]:
                c["tools"]["allow"] = [t for t in c["tools"]["allow"] if t not in targets]
            c["tools"]["deny"] = list(dict.fromkeys(c["tools"]["deny"] + targets))
        mutate(change)
    elif action == "shell":
        value = args.value.lower() in ("on", "true", "1", "yes")

        def change(c):
            c["allow_shell"] = value
            if value:
                c["read_only"] = False
                c["tools"]["deny"] = [t for t in c["tools"]["deny"] if t != "run_command"]
            else:
                c["tools"]["deny"] = list(dict.fromkeys(c["tools"]["deny"] + ["run_command"]))
        mutate(change)
    elif action == "readonly":
        value = args.value.lower() in ("on", "true", "1", "yes")

        def change(c):
            c["read_only"] = value
            if value:
                c["allow_shell"] = False
        mutate(change)
    elif action == "approvals":
        def change(c):
            c["approvals"]["mode"] = args.value
        mutate(change)
    elif action == "policy":
        def change(c):
            c["command_policy"]["mode"] = args.value
        mutate(change)
    elif action == "profile":
        def change(c):
            c.update(config.apply_profile(args.value, c))
        mutate(change)
    elif action == "root":
        path = str(Path(args.target).expanduser().resolve())

        def change(c):
            roots = c["allowed_roots"]
            if args.root_action == "add":
                c["allowed_roots"] = list(dict.fromkeys(roots + [path]))
            else:
                c["allowed_roots"] = [r for r in roots
                                      if str(Path(r).expanduser().resolve()) != path]
        mutate(change)
    elif action == "deny-root":
        path = str(Path(args.target).expanduser().resolve())

        def change(c):
            roots = c["denied_roots"]
            if args.root_action == "add":
                c["denied_roots"] = list(dict.fromkeys(roots + [path]))
            else:
                c["denied_roots"] = [r for r in roots
                                     if str(Path(r).expanduser().resolve()) != path]
        mutate(change)
    elif action in ("allow-command", "deny-command"):
        key = "allow" if action == "allow-command" else "deny"

        def change(c):
            c["command_policy"][key] = list(
                dict.fromkeys(c["command_policy"][key] + [args.target])
            )
        mutate(change)
    elif action == "rate":
        def change(c):
            c["rate_limit_per_min"] = args.value
        mutate(change)
    elif action == "quota":
        def change(c):
            c["quota"]["max_calls_per_hour"] = args.value
        mutate(change)
    elif action == "host":
        def change(c):
            c["allowed_hosts"] = list(dict.fromkeys(c["allowed_hosts"] + [args.target]))
        mutate(change)


# ---------------------------------------------------------------------------
# approvals
# ---------------------------------------------------------------------------


def cmd_approvals(args) -> None:
    queue = ApprovalQueue()
    if args.cleanup:
        print(f"  removed {queue.cleanup()} stale approval files")
    pending = queue.list_pending()
    if args.json:
        print(json.dumps(pending, indent=2))
        return
    if not pending:
        presentation.status("ok", "no pending approvals")
        return
    presentation.section("PENDING APPROVALS")
    print(f"  {len(pending)} pending approval(s):")
    for item in pending:
        print(f"    {item['id']}  {item.get('tool')}  "
              f"from {item.get('client', '?')}  "
              f"expires in {max(0, int(item.get('expires', 0) - time.time()))}s")
        for key, value in list((item.get("args") or {}).items())[:6]:
            print(f"        {key} = {str(value)[:100]}")
    print("\n  mcp-anywhere approve <id>   |   mcp-anywhere deny <id>")


def _decide(args, decision: str) -> None:
    queue = ApprovalQueue()
    if args.all:
        count = 0
        for item in queue.list_pending():
            count += int(queue.decide(item["id"], decision))
        print(f"  {decision}d {count} request(s)")
        return
    if not args.id:
        raise SystemExit("pass an approval id or --all")
    if queue.decide(args.id, decision):
        _audit(config.load_config(strict=False)).security(
            decision + "d", "approval", actor=args.id)
        print(f"  {decision}d {args.id}")
    else:
        raise SystemExit(f"no pending approval with id {args.id}")


def cmd_approve(args) -> None:
    _decide(args, "approve")


def cmd_deny(args) -> None:
    _decide(args, "deny")


def cmd_revoke(args) -> None:
    """Withdraw pending approval request(s) so they can never be approved."""
    queue = ApprovalQueue()
    if args.all:
        ids = [item["id"] for item in queue.list_pending()]
        count = sum(1 for approval_id in ids if queue.revoke(approval_id))
        print(f"  revoked {count} request(s)")
        return
    if not args.id:
        raise SystemExit("pass an approval id or --all")
    if queue.revoke(args.id):
        _audit(config.load_config(strict=False)).security(
            "revoked", "approval", actor=args.id)
        print(f"  revoked {args.id}")
    else:
        raise SystemExit(f"no approval with id {args.id}")


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


def cmd_config(args) -> None:
    action = args.config_action
    if action == "path":
        presentation.section("PRIVATE PATHS")
        presentation.kv("config", config.config_path())
        presentation.kv("tokens", config.tokens_path())
        presentation.kv("state", config.state_path())
        presentation.kv("logs", config.logs_dir())
        presentation.kv("data", config.data_dir())
        return
    if action == "show":
        cfg = config.load_config(strict=False)
        print(json.dumps(cfg, indent=2, sort_keys=True))
        return
    if action == "reset":
        config.save_config(dict(config.DEFAULTS))
        _audit(config.load_config(strict=False)).config_change("reset")
        presentation.status("ok", "configuration reset to defaults (token kept)")
        return
    if action == "set":
        def change(c):
            node = c
            parts = args.key.split(".")
            for part in parts[:-1]:
                if part not in node or not isinstance(node[part], dict):
                    raise SystemExit(f"unknown config key: {args.key}")
                node = node[part]
            leaf = parts[-1]
            if leaf not in node:
                raise SystemExit(f"unknown config key: {args.key}")
            current = node[leaf]
            if isinstance(current, bool):
                node[leaf] = config._as_bool(args.value, args.key)
            elif isinstance(current, int):
                node[leaf] = int(args.value)
            elif isinstance(current, list):
                node[leaf] = _parse_config_list(args.key, args.value)
            else:
                node[leaf] = args.value
        cfg = config.update_config(change)
        _audit(cfg).config_change("set", key=args.key)
        node: Any = cfg
        for part in args.key.split("."):
            node = node[part] if isinstance(node, dict) else None
        presentation.status("ok", f"{args.key} = {json.dumps(node)}")
        presentation.note("restart to apply: mcp-anywhere restart")


# ---------------------------------------------------------------------------
# uninstall
# ---------------------------------------------------------------------------


def _purge() -> None:
    data = config.data_dir()
    conf = config.config_dir()
    for path in (config.state_path(), config.config_path(), config.tokens_path(),
                 config.token_path(), config.quota_path()):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    shutil.rmtree(data, ignore_errors=True)
    try:
        shutil.rmtree(conf, ignore_errors=True)
    except OSError:
        pass


def cmd_uninstall(args) -> None:
    state = config.read_state()
    service.stop()
    _stop_pid(state.get("pid"))
    service.uninstall()
    if args.purge:
        _purge()
        print("removed service, data, logs and tokens")
    else:
        config.state_path().unlink(missing_ok=True)
        print("removed service (config and token kept; add --purge to delete)")


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-anywhere",
        description="MCPANYWHERE - a secure, cross-platform MCP server for your machine.",
        epilog="Docs: https://github.com/teaphile/mcpaw  |  Security: docs/security.md",
    )
    parser.add_argument("--version", action="version", version=f"mcp-anywhere {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # -- install ------------------------------------------------------------
    install = sub.add_parser("install", help="one-call automatic install")
    install.add_argument("--tunnel", default="auto",
                         choices=["auto", *config.TUNNEL_PROVIDERS])
    install.add_argument("--domain", default="", help="reserved hostname")
    install.add_argument("--name", default="", help="named Cloudflare tunnel")
    install.add_argument("--port", type=int, default=0)
    install.add_argument("--restrict", default="", help="colon-separated allowed roots")
    install.add_argument("--profile", default="", choices=list(config.PROFILES))
    install.add_argument("--approvals", default="", choices=list(config.APPROVAL_MODES))
    install.add_argument("--full-access", action="store_true",
                         help="no path jail (requires --accept-risk or --yes)")
    install.add_argument("--accept-risk", action="store_true")
    install.add_argument("--no-service", action="store_true")
    install.add_argument("--dry-run", action="store_true")
    install.add_argument("--yes", action="store_true", help="non-interactive")
    install.add_argument("--wait", type=int, default=180, help="seconds to wait for a URL")
    install.add_argument("--no-banner", action="store_true",
                         help="suppress the single CLI wordmark")
    install.set_defaults(func=cmd_install)

    # -- setup --------------------------------------------------------------
    setup = sub.add_parser("setup", help="guided manual setup with full explanations")
    setup.add_argument("--answers", default="", help="JSON file with wizard answers")
    setup.add_argument("--non-interactive", action="store_true")
    setup.add_argument("--dry-run", action="store_true")
    setup.add_argument("--wait", type=int, default=180)
    setup.add_argument("--no-banner", action="store_true",
                       help="suppress the single CLI wordmark")
    setup.set_defaults(func=cmd_setup)

    # -- lifecycle ----------------------------------------------------------
    up = sub.add_parser("up", help="run in the foreground (or --foreground)")
    up.add_argument("--foreground", action="store_true")
    up.set_defaults(func=cmd_up)
    sub.add_parser("down", help="stop everything").set_defaults(func=cmd_down)
    sub.add_parser("restart", help="restart the service").set_defaults(func=cmd_restart)
    sub.add_parser("status", help="show state and access policy").set_defaults(func=cmd_status)
    sub.add_parser("url", help="print the MCP URL").set_defaults(func=cmd_url)
    sub.add_parser("stdio", help="run a local stdio MCP server (no network)")
    sub.add_parser("banner", help="print the MCPANYWHERE banner")
    sub.add_parser("version", help="print version information")
    for name in ("stdio", "banner", "version"):
        sub.choices[name].set_defaults(
            func={"stdio": cmd_stdio, "banner": cmd_banner,
                  "version": cmd_version}[name])

    doctor_p = sub.add_parser("doctor", help="self-check + security posture")
    doctor_p.add_argument("--json", action="store_true")
    doctor_p.add_argument("--strict", action="store_true", help="fail on warnings too")
    doctor_p.set_defaults(func=cmd_doctor)

    logs = sub.add_parser("logs", help="tail service / tunnel / audit logs")
    logs.add_argument("-n", "--lines", type=int, default=40)
    logs.set_defaults(func=cmd_logs)

    audit = sub.add_parser("audit", help="inspect or verify the audit hash chain")
    audit.add_argument("--verify", action="store_true",
                       help="recompute the chain; exits 1 on tampering")
    audit.set_defaults(func=cmd_audit)

    # -- token --------------------------------------------------------------
    token = sub.add_parser("token", help="show, rotate, create or revoke tokens")
    token.add_argument("--show", action="store_true")
    token.add_argument("--rotate", action="store_true")
    token.add_argument("--list", action="store_true")
    token.add_argument("--create", default="", metavar="NAME")
    token.add_argument("--revoke", default="", metavar="ID")
    token.add_argument("--sync-scopes", action="store_true",
                       help="align primary token scopes with the active tool policy")
    token.add_argument("--scope", action="append", default=[],
                       help="scope for --create: read|write|exec|<tool>|* (repeatable; "
                            "default read)")
    token.add_argument("--ttl", type=int, default=0, help="lifetime in seconds")
    token.set_defaults(func=cmd_token)

    # -- access -------------------------------------------------------------
    access = sub.add_parser("access", help="manually grant/revoke capabilities")
    access_sub = access.add_subparsers(dest="access_action", required=True)
    access_sub.add_parser("show", help="show the full access matrix")
    for name in ("grant", "revoke"):
        p = access_sub.add_parser(name, help=f"{name} a tool or group")
        p.add_argument("target", help="tool name or group: read/write/exec/meta")
    for name in ("shell", "readonly"):
        p = access_sub.add_parser(name, help=f"turn {name} on/off")
        p.add_argument("value", choices=["on", "off"])
    p = access_sub.add_parser("approvals")
    p.add_argument("value", choices=list(config.APPROVAL_MODES))
    p = access_sub.add_parser("policy")
    p.add_argument("value", choices=list(config.COMMAND_POLICY_MODES))
    p = access_sub.add_parser("profile")
    p.add_argument("value", choices=list(config.PROFILES))
    for name in ("root", "deny-root"):
        p = access_sub.add_parser(name)
        p.add_argument("root_action", choices=["add", "rm"])
        p.add_argument("target")
    for name in ("allow-command", "deny-command"):
        p = access_sub.add_parser(name)
        p.add_argument("target")
    for name in ("rate", "quota"):
        p = access_sub.add_parser(name)
        p.add_argument("value", type=int)
    p = access_sub.add_parser("host")
    p.add_argument("target")
    access.set_defaults(func=cmd_access)

    # -- approvals ----------------------------------------------------------
    approvals = sub.add_parser("approvals", help="list pending human approvals")
    approvals.add_argument("--json", action="store_true")
    approvals.add_argument("--cleanup", action="store_true")
    approvals.set_defaults(func=cmd_approvals)
    for name, fn in (("approve", cmd_approve), ("deny", cmd_deny),
                     ("revoke", cmd_revoke)):
        p = sub.add_parser(name, help=f"{name} a pending tool call")
        p.add_argument("id", nargs="?")
        p.add_argument("--all", action="store_true")
        p.set_defaults(func=fn)

    # -- config -------------------------------------------------------------
    conf = sub.add_parser("config", help="inspect or edit configuration")
    conf_sub = conf.add_subparsers(dest="config_action", required=True)
    conf_sub.add_parser("show")
    conf_sub.add_parser("path")
    conf_sub.add_parser("reset")
    p = conf_sub.add_parser("set")
    p.add_argument("key")
    p.add_argument("value")
    conf.set_defaults(func=cmd_config)

    # -- uninstall ----------------------------------------------------------
    uninstall = sub.add_parser("uninstall", help="remove the service")
    uninstall.add_argument("--purge", action="store_true",
                           help="also delete config, token, logs and data")
    uninstall.set_defaults(func=cmd_uninstall)
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except SystemExit:
        raise
    except config.ConfigError as exc:
        print(f"configuration error: {exc}\n"
              f"  fix {config.config_path()} or run: mcp-anywhere config reset",
              file=sys.stderr)
        raise SystemExit(2) from exc
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        raise SystemExit(130) from None
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
