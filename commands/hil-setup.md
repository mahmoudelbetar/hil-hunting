---
name: hil-setup
description: "Install or repair the HIL browser toolkit (hil-burp + hil-caido), check prerequisites (python3, venv, websocket-client, Chromium, xdotool), and wire the Claude Code skill/commands. Usage: /hil-setup [--check] [--skip-deps] [--yes]"
argument-hint: "[--check] [--skip-deps] [--yes]"
---

# /hil-setup — install/check the HIL browser toolkit

Install or repair both HIL browser backends for the current user. Do not run
package installs blindly if `--check` was requested.

1. Locate the plugin/installer directory. Use `$CLAUDE_PLUGIN_ROOT` if set and it
   contains `install.sh`; otherwise search the installed plugin cache/marketplace:

   ```bash
   ROOT="${CLAUDE_PLUGIN_ROOT:-}"
   if [ -z "$ROOT" ] || [ ! -f "$ROOT/install.sh" ]; then
     ROOT=$(find "$HOME/.claude/plugins" -path '*hil-browser*/install.sh' -print -quit 2>/dev/null | xargs -r dirname)
   fi
   printf 'plugin_root=%s\n' "${ROOT:-NOT_FOUND}"
   ```

2. Run a read-only prerequisite check first:

   ```bash
   bash "$ROOT/install.sh" --check
   ```

3. Then run the idempotent installer, forwarding any user flags from
   `$ARGUMENTS` (for example `--skip-deps`), plus `--yes`:

   ```bash
   bash "$ROOT/install.sh" $ARGUMENTS --yes
   ```

4. Verify the installed commands resolve and engines start:

   ```bash
   command -v hil-burp hil-caido
   hil-burp --help >/dev/null && echo hil-burp-ok
   hil-caido --help >/dev/null && echo hil-caido-ok
   ```

5. Report:
   - paths of the two launchers and their `HIL_HOME` directories,
   - detected Chromium path and Python interpreter,
   - proxy endpoints (`Burp 127.0.0.1:8080`, `Caido 127.0.0.1:8081`),
   - whether the shell PATH needs refreshing.

Notes:
- Safe to re-run; existing `config.json`, profiles, and state are preserved.
- Default per-user install: `~/.local/share/hil-toolkit` with launchers in
  `~/.local/bin` (root may use `/usr/local/bin`). Pass `--prefix`, `--burp-home`,
  `--caido-home`, or `--bin-dir` to customize.
- If prerequisites cannot be installed automatically, show the exact failing
  check from `--check` and the manual command needed.
