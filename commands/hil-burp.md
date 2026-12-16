---
name: hil-burp
description: "Run the Burp-backed HIL browser harness for human-in-the-loop engagement work (magic links, OTP, captcha, consent, UI state machines, in-page authenticated fetch). Usage: /hil-burp <start|status|snap|checkpoint|handoff|...> [args]"
argument-hint: "<command> [args]"
---

# /hil-burp — human-in-the-loop browser via Burp

Use the **hil-browser** skill with backend **burp** for this request.

User request / arguments: `$ARGUMENTS`

Preflight:
1. Ensure `hil-burp` exists (`command -v hil-burp`). If not, locate the plugin
   installer and run `bash "$ROOT/install.sh" --yes` (or tell the user to run
   `/hil-setup`).
2. Confirm which proxy is available: Burp is expected at `127.0.0.1:8080`.
   Caido is the other backend (`hil-caido`); keep their profiles, configs, and
   CDP pools isolated.
3. Follow the `hil-browser` skill exactly, using the **Burp** backend:
   - config proxy `http://127.0.0.1:8080`
   - CDP legacy ports `9222,9333,9444,9555,9666,9777` (range `9222-9422`)
   - capture inspection via Burp MCP (`mcp__burp__*`) where available.
4. Scope is fail-closed: do not start/open/inpage/fetchas a URL without an
   in-scope entry from the engagement `scope.json` (`--scope` or config).
5. Never return, log, or paste cookies/tokens/OTP values; use `handoff`
   overlays and redacted output. Ask the human for checkpoints instead of
   bypassing authentication or captcha.

Run the requested operation now; if the request is just `/hil-burp`, show
status (`hil-burp status`), current config/home paths, and the minimal next
command.
