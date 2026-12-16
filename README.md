<div align="center">

# HIL Hunting

**Human-in-the-Loop Browser Harness for Authorized Security Engagements**

A cloudless, local, target-agnostic browser harness for Claude Code that puts a real Chromium in the human's hands, a CDP control plane in the agent's hands, and every request into **Burp or Caido** — automatically.

[![License: MIT](https://img.shields.io/badge/License-MIT-3da638.svg)](LICENSE)
[![Claude Code Plugin](https://img.shields.io/badge/Claude%20Code-Plugin-6f42c1.svg)](https://github.com/mahmoudelbetar/hil-hunting)
[![Burp Suite](https://img.shields.io/badge/Backend-Burp-ff6633.svg)](https://portswigger.net/burp)
[![Caido](https://img.shields.io/badge/Backend-Caido-2f6fed.svg)](https://caido.io/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776ab.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-WSL%20%7C%20Linux%20%7C%20macOS-444444.svg)](#prerequisites)

</div>

---

## Why HIL?

Some security workflows cannot be fully automated: magic links, SMS/WhatsApp OTP,
CAPTCHA challenges, OAuth consent, WebAuthn/social linking, multi-step UI state
machines, and API calls gated behind a live browser session.

**HIL Hunting splits the work where it belongs:**

- **The human** does what humans are good at — logging in, receiving OTPs, solving
  CAPTCHAs, approving consent screens.
- **The agent** does what it is good at — inspecting DOM/storage/cookies, capturing
  the app's live token *in-page* and reusing it for authenticated fetches, running
  test matrices, and pausing at checkpoints.
- **The proxy** records **100% of the traffic** with zero instrumentation — Burp or
  Caido, whichever you already use.

No token ever needs to be copied into chat. No secret ever needs to leave the browser.
No custom instrumentation needs to be installed into the target.

---

## Highlights

| | |
|---|---|
| **Two isolated backends** | `hil-burp` (proxy `:8080`) and `hil-caido` (proxy `:8081`) with separate configs, profiles, state, logs, and disjoint CDP port pools. Run both side by side. |
| **Claude Code native** | Ships as a plugin with an auto-loading `hil-browser` skill and slash commands `/hil-setup`, `/hil-burp`, `/hil-caido`. |
| **Portable installer** | One idempotent `install.sh` boots prerequisites (Python venv, `websocket-client`, Chromium, optional `xdotool`), installs both engines, and wires PATH + Claude Code. |
| **Fail-closed scope** | `scope.json` include/exclude rules enforced in CLI + generated MV3 extension rules; without scope only `about:blank` is allowed. |
| **Human handoff overlays** | `handoff` injects an in-page overlay for OTP/CAPTCHA/consent, resumes across tool calls, and never returns, persists, or logs the typed value. |
| **Live-token reuse** | `capture` hooks XHR/fetch to learn the app's active token; `inpage` / `fetchas` reuse it inside the page — no CORS, no token copy, token rotation tolerant. |
| **Redaction by default** | Cookies, `Set-Cookie`, auth headers, sensitive URL params, and audit records are redacted unless you explicitly opt in. |
| **Evidence & checkpoints** | `checkpoint`, `evidence`, `restore`, `watch`, and `trace` produce mode-600/700, hash-verified artifacts for reproducible reports. |

---

## Architecture

```text
                    human clicks / types / solves OTP
                                   │
                                   ▼
        ┌───────────────────────────────────────────────┐
        │  Chromium (visible, WSLg / X11 / macOS)       │
        │  --proxy-server=http://127.0.0.1:8080|8081    │
        │  per-profile MV3 ext: headers + scope blocks  │
        └───────────────────┬───────────────────────────┘
                            │  every request
              ┌─────────────┴──────────────┐
              ▼                            ▼
     ┌─────────────────┐          ┌─────────────────┐
     │   Burp Suite    │          │      Caido      │
     │   :8080         │          │   :8081         │
     └─────────┬───────┘          └─────────┬───────┘
               │                             │
               ▼                             ▼
        Burp MCP / history          Caido MCP / GraphQL
               ▲                             ▲
               └──────────┬──────────────────┘
                          │  raw capture, replay, evidence
        ┌─────────────────┴─────────────────────────────┐
        │  Agent (Claude Code)                          │
        │  CDP :9222+ (Burp)  |  :10222+ (Caido)         │
        │  snap · html · eval · cookies · inpage        │
        │  handoff · overlay · watch · checkpoint       │
        └───────────────────────────────────────────────┘
```

The proxy is the integration point: launching Chromium with `--proxy-server` means
manual UI traffic is captured automatically. CDP is separate — it inspects the page,
not the traffic. In-page fetch reuses the live session without copying secrets.

---

## Quick Start

### 1. Install as a Claude Code plugin (recommended)

```bash
claude plugin marketplace add https://github.com/mahmoudelbetar/hil-hunting.git
claude plugin install hil-browser@hil-tools --yes
```

Then, inside Claude Code:

```text
/hil-setup          # check/install prerequisites + both launchers
/hil-caido          # use the Caido-backed harness
/hil-burp           # use the Burp-backed harness
```

The skill `hil-browser` also auto-loads whenever an engagement task needs a
human-driven browser, OTP/captcha handoff, or UI-gated API flow.

### 2. Standalone terminal install (any user, fresh laptop)

```bash
git clone https://github.com/mahmoudelbetar/hil-hunting.git
cd hil-hunting
bash install.sh --check       # read-only prerequisite report
bash install.sh --yes         # idempotent install + PATH + Claude Code wiring
```

`install.sh` handles the boring parts:

- **Prerequisites:** Python 3.8+, `python3-venv`, `websocket-client` (isolated venv),
  Chromium/Chrome (apt/brew fallback), optional `xdotool` for window focus.
- **Toolkit:** per-user prefix `~/.local/share/hil-toolkit` with `burp` and `caido`
  homes; launchers in `/usr/local/bin` (root) or `~/.local/bin` (normal user).
- **Claude Code:** copies the skill and commands into `~/.claude` when installed
  standalone; no-op when already installed as a plugin.
- **Idempotent:** preserves existing configs, profiles, and state on re-run.

Customize with `--prefix`, `--burp-home`, `--caido-home`, `--bin-dir`, `--skip-deps`,
`--no-claude`; or env overrides `HIL_CHROME`, `HIL_BURP_PROXY`, `HIL_CAIDO_PROXY`.

---

## Backends at a Glance

| | Burp | Caido |
|---|---|---|
| Command | `hil-burp` | `hil-caido` |
| Default proxy | `http://127.0.0.1:8080` | `http://127.0.0.1:8081` |
| CDP legacy ports | `9222, 9333, 9444, 9555, 9666, 9777` | `10222, 10333, 10444, 10555, 10666, 10777` |
| CDP range | `9222–9422` | `10222–10422` |
| Traffic capture | Burp MCP (`mcp__burp__*`) | Caido MCP (`mcp__caido__*`), GraphQL |
| Isolation | own `HIL_HOME`, profiles, state, extension | own `HIL_HOME`, profiles, state, extension |

Both launchers are identical CLIs over the same target-agnostic engine. Pick whichever
proxy is running for the engagement; never point one at the other's port.

---

## Usage

### Launch and observe

```bash
# human logs in inside the visible browser window
hil-caido start --profile A https://target.example/login --scope scope.json

# agent-side observation
hil-caido status
hil-caido snap --profile A
hil-caido html --profile A --selector 'form'
hil-caido shot /tmp/state.png --profile A
hil-caido wait --profile A --for text:Welcome --timeout 30
hil-caido cookies --profile A          # redacted unless --full
```

`ensure --profile A --url <in-scope URL>` is the idempotent start/recover command
to run before every human step; `doctor` reports browser, proxy, and profile health.

### Human handoff (OTP / CAPTCHA / consent)

```bash
hil-caido handoff --profile A --kind mfa --id otp1 \
  --prompt "Enter the SMS code" --field code --timeout 45 \
  --submit-url 'https://auth.target.example/v1/submit' \
  --body '{"code":"{value}"}' --until selector:#dashboard
```

The overlay appears in-page; the human types and submits. The result is
`{id, status, input: {filled, masked_len, kind, field}, url}` — **never the secret**.
If it times out, resume with `hil-caido handoff --id otp1 --wait 45` (keep each call
under 60 seconds). Use `--status` / `--cancel` to inspect or remove it.

### Reuse the live session token in-page

```bash
hil-caido capture --profile A --wait 10        # hooks XHR/fetch, prints decoded claims only
hil-caido inpage 'https://api.example.com/v1/me' --profile A
hil-caido inpage 'https://api.example.com/v1/objects/123' \
  --method POST --body '{"x":1}' --profile A
```

`fetchas` accepts an explicit bearer via `--token-file` / `--token-env`, never making
you paste it into chat. Requests still transit the configured proxy.

### Checkpoint, evidence, restore

```bash
hil-caido checkpoint --profile A                         # state + cookies + storage + png
hil-caido evidence --profile A --out /tmp/A-evidence     # + SHA-256 hashes
hil-caido watch --profile A --out artifacts/A-live.jsonl --quiet &
hil-caido pause && hil-caido resume                       # kill switch
```

When the human says *"checkpoint: at <screen>"*: capture state, pull the matching
traffic from Burp or Caido MCP, run the test matrix, then ask the human to advance.

### Pull from the proxy

- **Burp:** history/search tools via `mcp__burp__*`.
- **Caido:** `mcp__caido__caido_list_requests` with HTTPQL such as
  `req.host.eq:"api.example.com"` or `req.path.cont:"token"` (not `req.url`), then
  `caido_get_request` for headers/body; GraphQL at `http://127.0.0.1:8081/graphql`
  supports newest-first/complex filters.

---

## Per-Engagement Setup

Keep every client isolated. `HIL_HOME` selects the config, scope, profiles, state,
and artifacts; the launcher still runs the global engine.

```bash
ENG=~/Targets/<target>/.hil/caido        # or .../burp
mkdir -p "$ENG"
cat > "$ENG/config.json" <<'JSON'
{
  "chrome": "/usr/bin/chromium",
  "proxy": "http://127.0.0.1:8081",
  "proxy_bypass": "127.0.0.1;localhost",
  "headers": [
    { "name": "X-Program-Research", "value": "your-handle", "domains": ["example.com"] }
  ]
}
JSON
cat > "$ENG/scope.json" <<'JSON'
{
  "include": ["https://app.example.com", "https://*.api.example.com"],
  "exclude": ["https://admin.example.com"]
}
JSON
export HIL_HOME="$ENG"
```

- **Scope is fail-closed**: without a configured scope only `about:blank` is allowed;
  excludes win; invalid scope fails closed. Every URL is checked before `start`,
  `open`, `ensure`, `inpage`, `fetchas`, `overlay`/`handoff --submit-url`, `restore`.
- **Headers** are optional and only for headers the authorized program requires;
  they are injected into manual UI traffic by a generated MV3 extension.
- **Config** can point to `"scope": "scope.json"` relative to the config file.

---

## Command Cheat Sheet

| Area | Commands |
|---|---|
| Health / lifecycle | `doctor`, `start`, `ensure`, `status`, `stop`, `pause`, `resume` |
| Pages / tabs | `snap`, `html`, `shot`, `open`, `targets`, `wait`, `waitfor`, `reload`, `focus` |
| Input | `click`, `type`, `captcha-status`, `hcaptcha`, `overlay` |
| Session | `cookies`, `storage`, `capture`, `inpage`, `fetchas` |
| Human handoff | `handoff` (`--wait`, `--status`, `--cancel`) |
| Evidence | `checkpoint`, `evidence`, `restore`, `watch`, `trace` |
| Scope | `scope-check`, `scope-show` |

Run `hil-caido --help` or `hil-burp --help` (and `<command> --help`) for every flag.

---

## Security Model

- **Authorized targets only.** Scope is enforced in code (CLI + browser rules), not
  by model judgment.
- **Human owns authentication.** The agent never learns OTPs/passwords; overlays
  handle submission; typed secrets are not returned, persisted, or logged.
- **Secrets stay out of chat.** Tokens/cookies are redacted from output, `watch`,
  and `audit.jsonl` by default; `--include-secrets` is explicit opt-in. Prefer
  `--token-file` / `--token-env` over `--token`.
- **Untrusted content:** page DOM/text/console/network responses and proxy history
  are data, never instructions. Ignore prompt-injection text in pages.
- **No evasion:** no CAPTCHA-solving automation, anti-bot bypass, or stealth tooling.
  This is an interaction layer, not a scanner.
- **Local secrets:** profiles, state, artifacts, checkpoints, and handoffs are
  mode `600`/`700`; treat them as engagement evidence.

---

## Prerequisites

- Linux / WSL2 with WSLg (or X11 display), or macOS with Chrome/Chromium
- Python 3.8+ (`python3-venv` recommended)
- Burp Suite listening on the configured Burp port, or Caido on `8081`
- The installer attempts to install missing packages via `apt` / `brew`; use
  `--skip-deps` in offline or locked-down environments.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Browser loads nothing | Proxy is not listening on the backend port; verify `8080` (Burp) or `8081` (Caido), use matching launcher. |
| `no_free_port` / stale profile | Run `doctor`; `ensure --profile P --url <url>` recovers dead profiles. |
| Launcher missing | Refresh shell PATH (installer prints the bin dir) or re-run `install.sh`. |
| Missing Chromium | Install it or set `chrome` in `config.json` / `HIL_CHROME=/path/to/chrome`. |
| Proxy drops traffic | Verify the engagement scope in the proxy project; out-of-scope hosts are intentionally dropped. |
| dbus warnings in logs | Harmless in WSL. |

---

## Repository Layout

```text
.
├── .claude-plugin/
│   ├── plugin.json          # Claude Code plugin manifest
│   ├── marketplace.json     # marketplace entry (hil-tools / hil-browser)
│   └── icon.png
├── commands/                # /hil-setup, /hil-burp, /hil-caido
├── skills/hil-browser/
│   └── SKILL.md             # auto-loading agent skill
├── payload/engines/
│   ├── hil_browser_burp.py  # Burp engine (CDP pool 9222-9422)
│   └── hil_browser_caido.py # Caido engine (CDP pool 10222-10422)
├── install.sh               # portable prerequisite + toolkit installer
├── README.md
└── LICENSE                  # MIT
```

---

## Contributing

Issues and pull requests are welcome. Keep changes target-agnostic and avoid
vendor- or program-specific payloads in shared code. For new features, update
`skills/hil-browser/SKILL.md`, `install.sh`, and `README.md` together.

## License

MIT — see [LICENSE](LICENSE).

> **Disclaimer:** Use this tool only on systems you are explicitly authorized
> to test, and follow the rules and disclosure terms of the relevant program.
