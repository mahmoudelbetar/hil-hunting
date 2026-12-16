# hil-browser - portable HIL browser toolkit for Claude Code (Burp + Caido)

A Claude Code plugin + standalone installer for human-in-the-loop (HIL) browser
engagements. It provides both backends as global commands:

| Command | Proxy | CDP ports | Capture |
|---|---|---|---|
| `hil-burp` | `http://127.0.0.1:8080` | `9222,9333,9444,9555,9666,9777` / `9222-9422` | Burp MCP |
| `hil-caido` | `http://127.0.0.1:8081` | `10222,10333,10444,10555,10666,10777` / `10222-10422` | Caido MCP |

A visible Chromium is driven by the human, controlled by the agent over CDP,
while every request is captured by the chosen proxy. Use it for magic links,
SMS/WhatsApp OTP, CAPTCHA/consent handoffs, WebAuthn/social linking, multi-step
UI state machines, and UI-gated APIs that automation cannot finish alone.

## Install (pick one)

### 1. Claude Code plugin (recommended for Claude Code users)

```bash
claude plugin marketplace add /path/to/hil-plugin      # or your git URL
claude plugin install hil-browser@hil-tools --yes
```

Then in Claude Code run `/hil-setup` (or let the first `/hil-caido` or
`/hil-burp` command call the installer). `/hil-setup` runs the bundled
`install.sh` from the plugin root, bootstraps prerequisites, and installs both
launchers.

### 2. Standalone bootstrap (terminal - any user, fresh laptop)

```bash
bash install.sh              # add --check first for a read-only report
# or non-interactive: bash install.sh --yes
```

`install.sh` is idempotent and portable:
- checks and installs prerequisites: Python 3.8+, `python3-venv`,
  `websocket-client` (isolated venv), Chromium/Chrome, optional `xdotool`;
- installs both engines under a per-user toolkit prefix
  (`~/.local/share/hil-toolkit` by default);
- creates isolated homes `<prefix>/burp` and `<prefix>/caido` with default configs;
- writes `hil-burp` and `hil-caido` to `/usr/local/bin` (root) or `~/.local/bin`
  (normal users), adding the PATH entry if needed;
- copies the `hil-browser` skill and `/hil-burp`, `/hil-caido`, `/hil-setup`
  commands into `~/.claude` so Claude Code can use them immediately;
- preserves existing configs, profiles, and state on re-run.

Useful flags: `--check`, `--skip-deps`, `--prefix DIR`, `--burp-home DIR`,
`--caido-home DIR`, `--bin-dir DIR`, `--no-claude`, `--yes`.
Environment overrides: `HIL_CHROME`, `HIL_BURP_PROXY`, `HIL_CAIDO_PROXY`,
`HIL_TOOLKIT_DIR`, `HIL_BURP_HOME`, `HIL_CAIDO_HOME`, `HIL_BIN_DIR`.

### 3. Try the plugin for one session without installing globally

```bash
claude --plugin-dir /path/to/hil-plugin
```

## Use

```bash
hil-caido --help
hil-caido doctor
hil-caido start --profile A https://target.example/login --scope scope.json
hil-caido snap --profile A
hil-caido handoff --profile A --kind mfa --id otp1 --prompt "Enter the SMS code" --field code --timeout 45
hil-caido stop --profile A

# Burp twin
hil-burp start --profile A https://target.example/login --scope scope.json
```

In Claude Code:
- skill `hil-browser` auto-loads for HIL browser work;
- `/hil-setup` installs/repairs prerequisites;
- `/hil-caido` and `/hil-burp` run the corresponding backend workflow.

Per-engagement isolation and fail-closed scope are built in (scope
include/exclude, `--scope scope.json` or `"scope"` in `config.json`). Set
`HIL_HOME=<engagement-dir>` to keep configs/profiles/state separate per client.
Use one directory per engagement, for example `~/Targets/<target>/.hil/burp`
or `~/Targets/<target>/.hil/caido`.

## Security notes

- Authorized targets only; scope is fail-closed and enforced in CLI plus
  generated extension rules.
- Never paste tokens/cookies/OTPs into chat or external services; use `handoff`
  overlays and `--token-file` / `--token-env`. Outputs/audits are redacted by
  default.
- Profiles, state, artifacts, checkpoints, and handoffs contain secrets
  (mode 600/700). Treat them as engagement data.
- No CAPTCHA-solving automation or anti-bot evasion; the human completes
  authentication steps.

## Plugin layout

```
.claude-plugin/plugin.json       Claude Code plugin manifest
.claude-plugin/marketplace.json  marketplace entry (hil-tools / hil-browser)
commands/                        /hil-setup, /hil-burp, /hil-caido
skills/hil-browser/SKILL.md      auto-loading agent skill
payload/engines/                 both target-agnostic HIL engines
install.sh                       portable prerequisite + toolkit installer
```
