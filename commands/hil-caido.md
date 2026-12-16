---
name: hil-caido
description: "Run the Caido-backed HIL browser harness for human-in-the-loop engagement work (magic links, OTP, captcha, consent, UI state machines, in-page authenticated fetch). Usage: /hil-caido <start|status|snap|checkpoint|handoff|...> [args]"
argument-hint: "<command> [args]"
---

# /hil-caido — human-in-the-loop browser via Caido

Use the **hil-browser** skill with backend **caido** for this request.

User request / arguments: `$ARGUMENTS`

Preflight:
1. Ensure `hil-caido` exists (`command -v hil-caido`). If not, locate the plugin
   installer and run `bash "$ROOT/install.sh" --yes` (or tell the user to run
   `/hil-setup`).
2. Confirm which proxy is available: Caido is expected at `127.0.0.1:8081`.
   Burp is the other backend (`hil-burp`); keep their profiles, configs, and CDP
   pools isolated.
3. Follow the `hil-browser` skill exactly, using the **Caido** backend:
   - config proxy `http://127.0.0.1:8081`
   - CDP legacy ports `10222,10333,10444,10555,10666,10777` (range `10222-10422`)
   - capture inspection via Caido MCP (`mcp__caido__caido_list_requests` /
     `caido_get_request`) where available.
4. Scope is fail-closed: do not start/open/inpage/fetchas a URL without an
   in-scope entry from the engagement `scope.json` (`--scope` or config).
5. Never return, log, or paste cookies/tokens/OTP values; use `handoff`
   overlays and redacted output. Ask the human for checkpoints instead of
   bypassing authentication or captcha.

Run the requested operation now; if the request is just `/hil-caido`, show
status (`hil-caido status`), current config/home paths, and the minimal next
command.
