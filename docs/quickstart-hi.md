# शुरुआत (Hinglish Quickstart)

> **सबसे ज़रूरी बात:** MCP URL एक password है। इसे किसी chat, screenshot, issue
> या log में paste मत कीजिए। `run_command` एक **shell** है, sandbox नहीं -
> `allowed_roots` इसे रोकता नहीं। पूरा threat model: [security.md](security.md).

## 1. एक ही command - automatic install

**Linux / macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh | bash
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 | iex
```

Installer ये करता है:

- private `uv` + Python 3.12 + venv install;
- `mcp-anywhere` package + 256-bit token (`0600` file, `0700` directory);
- `balanced` profile + file tools के लिए `~/mcp-anywhere-workspace` jail;
- user-level service (systemd `--user` / LaunchAgent / Scheduled Task) ताकि
  reboot/login के बाद भी MCP चले;
- अगर Tailscale / ngrok / Cloudflare named tunnel पहले से usable है तो stable
  public URL; **नहीं तो permanent local-only service** - कोई ephemeral URL
  नहीं। `quick` सिर्फ testing के लिए, auto-detect इसे चुनता नहीं;
- एक ही structured **MCPANYWHERE** wordmark, URLs, exact access granted और
  बचे हुए risks (bootstrap script सिर्फ `[BOOTSTRAP]` steps दिखाता है)।

पहले script पढ़ना चाहें (safer habit):

```bash
curl -fsSLO https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh
less install.sh && bash install.sh --check
```

कुछ useful variants:

```bash
bash install.sh --tunnel none           # सिर्फ local, कोई inbound internet नहीं
bash install.sh --profile readonly      # सबसे safe: कोई write, कोई shell नहीं
bash install.sh --approvals sensitive   # हर write/command पर human approval
bash install.sh --dry-run               # plan दिखाएगा, कुछ start नहीं करेगा
```

## 2. Guided manual setup - हर choice समझ कर

```bash
bash install.sh --manual
# Windows:
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Manual
# package पहले से हो तो:
mcp-anywhere setup
```

Wizard 9 सवाल पूछता है - network exposure, tunnel, profile, directories,
shell, approvals, auth method, command policy, persistence. हर option बताता है
**क्या install होगा, क्या access मिलेगा, क्या data machine से बाहर जाएगा और
कौन-सा risk बचेगा।** आख़िर में पूरा summary और `YES` confirm; उससे पहले कुछ
भी write नहीं होता।

Scripted/fleet के लिए:

```bash
mcp-anywhere setup --answers answers.json --dry-run
```

पूरा choice-by-choice reference: [manual-setup.md](manual-setup.md)।

## 3. URL और ChatGPT

```bash
mcp-anywhere url
# https://your-box.tail1234.ts.net/t/<token>/mcp
```

ChatGPT -> **Settings -> Connectors -> Add custom connector** -> URL paste करें,
**Authentication = None** (token path में है)। Details: [chatgpt.md](chatgpt.md)।

Local clients के लिए network ही मत खोलिए:

```bash
mcp-anywhere stdio     # no port, no token, no tunnel
```

## 4. Access control - जितना चाहें उतना ही दें

```bash
mcp-anywhere access show                 # पूरा matrix
mcp-anywhere access shell off            # REAL confinement (run_command हट जाता है)
mcp-anywhere access readonly on
mcp-anywhere access root add ~/projects  # file jail बढ़ाएँ
mcp-anywhere access grant delete_path
mcp-anywhere access approvals sensitive
mcp-anywhere access policy allowlist
mcp-anywhere access allow-command "git status"
mcp-anywhere restart
```

**ध्यान दें:** shell चालू रहते हुए agent `~/.ssh/id_rsa` पढ़ सकता है, चाहे
`allowed_roots` कुछ भी हो। सच में सीमित करना है तो `access shell off` या
OS-level sandbox/VM इस्तेमाल करें।

Headless service में approvals:

```bash
mcp-anywhere approvals
mcp-anywhere approve a_1a2b3c4d
mcp-anywhere deny --all
```

## 5. Token, health, logs

```bash
mcp-anywhere status
mcp-anywhere doctor            # ~30 checks
mcp-anywhere doctor --strict
mcp-anywhere logs -n 80
mcp-anywhere token --create phone --scope read --ttl 3600
mcp-anywhere token --rotate    # पुराने सब tokens तुरंत invalid; connector update करें
```

अगर URL कभी leak हो जाए: `mcp-anywhere down` -> `token --rotate` -> audit log
देखें -> connector update -> `doctor --strict` -> `restart`। Rotation से पहले जो
actions हुए हैं वो undo नहीं होते। Details: [operations.md](operations.md)।

## 6. समस्या आए तो

| Problem | Fix |
| --- | --- |
| `404` | token गलत / rotate हो चुका है: `mcp-anywhere url` |
| `421` | Host allowlist में नहीं: `access host <hostname>`, `restart` |
| `429` | rate limit / auth lockout: 60s रुकें, `logs` देखें |
| tool missing / `tool_disabled` | `access show`, `access grant <tool>`, `restart` |
| `allowed roots` error | `access root add <path>`, `restart` |
| service reboot पर नहीं उठा | `systemctl --user status mcp-anywhere`, `loginctl show-user "$USER" -p Linger` |
| URL reboot पर बदल गया | आप `quick` पर हैं; stable provider चुनें |

और detail: [troubleshooting.md](troubleshooting.md), [cli.md](cli.md),
[configuration.md](configuration.md)।

## 7. हटाना

```bash
mcp-anywhere uninstall --purge
# या: bash scripts/uninstall.sh
```

आपका `~/mcp-anywhere-workspace` **delete नहीं** होता।
