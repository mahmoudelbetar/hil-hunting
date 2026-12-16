#!/usr/bin/env bash
# =============================================================================
# HIL browser toolkit installer (Burp + Caido) with Claude Code integration
#
# Idempotent, portable, per-user friendly.
#   - checks / installs prerequisites (python3, python3-venv, Chromium, xdotool,
#     websocket-client) when possible
#   - installs both engines under a toolkit prefix (default ~/.local/share/hil-toolkit)
#   - creates isolated homes: <prefix>/burp and <prefix>/caido (config + state + profiles)
#   - writes commands: hil-burp and hil-caido into a PATH bin dir
#   - copies the hil-browser skill and slash commands into ~/.claude for Claude Code
#     when the script is used standalone (plugin installs already provide them)
#
# Usage:
#   bash install.sh [options]
#
# Options:
#   --prefix DIR      toolkit prefix (default: $XDG_DATA_HOME/hil-toolkit or
#                     ~/.local/share/hil-toolkit)
#   --burp-home DIR   HIL_HOME for hil-burp (default: <prefix>/burp)
#   --caido-home DIR  HIL_HOME.Anything_HOME for hil-caido (default: <prefix>/caido)
#   --bin-dir DIR     where to place hil-burp / hil-caido
#                     (default: /usr/local/bin if root+writable, else ~/.local/bin)
#   --skip-deps       do not apt/brew/pip install anything; fail if required deps missing
#   --check           report prerequisites and paths only; change nothing
#   --no-claude       do not copy skills/commands into ~/.claude
#   -y, --yes         non-interactive (accepted for automation; install is non-interactive)
#   -h, --help        show this help
#
# Environment overrides:
#   HIL_TOOLKIT_DIR, HIL_BURP_HOME, HIL_CAIDO_HOME, HIL_BIN_DIR, HIL_CHROME,
#   HIL_BURP_PROXY (default http://127.0.0.1:8080),
#   HIL_CAIDO_PROXY (default http://127.0.0.1:8081)
# =============================================================================
set -euo pipefail

VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD_DIR="$SCRIPT_DIR/payload"

PREFIX="${HIL_TOOLKIT_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/hil-toolkit}"
BURP_HOME="${HIL_BURP_HOME:-}"
CAIDO_HOME="${HIL_CAIDO_HOME:-}"
BIN_DIR="${HIL_BIN_DIR:-}"
BURP_PROXY="${HIL_BURP_PROXY:-http://127.0.0.1:8080}"
CAIDO_PROXY="${HIL_CAIDO_PROXY:-http://127.0.0.1:8081}"
SKIP_DEPS=0
CHECK_ONLY=0
ASSUME_YES=0
NO_CLAUDE=0

usage() {
  sed -n '2,/^# =============================================================================/p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      [ "$#" -ge 2 ] || { echo "missing value for --prefix" >&2; exit 2; }
      PREFIX="$2"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --burp-home)
      [ "$#" -ge 2 ] || { echo "missing value for --burp-home" >&2; exit 2; }
      BURP_HOME="$2"; shift 2 ;;
    --burp-home=*) BURP_HOME="${1#*=}"; shift ;;
    --caido-home)
      [ "$#" -ge 2 ] || { echo "missing value for --caido-home" >&2; exit 2; }
      CAIDO_HOME="$2"; shift 2 ;;
    --caido-home=*) CAIDO_HOME="${1#*=}"; shift ;;
    --bin-dir)
      [ "$#" -ge 2 ] || { echo "missing value for --bin-dir" >&2; exit 2; }
      BIN_DIR="$2"; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#*=}"; shift ;;
    --skip-deps) SKIP_DEPS=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --no-claude) NO_CLAUDE=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

[ -n "$BURP_HOME" ] || BURP_HOME="$PREFIX/burp"
[ -n "$CAIDO_HOME" ] || CAIDO_HOME="$PREFIX/caido"
if [ -z "$BIN_DIR" ]; then
  if [ "$(id -u)" -eq 0 ] && [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    BIN_DIR="/usr/local/bin"
  else
    BIN_DIR="$HOME/.local/bin"
  fi
fi

log()  { printf '[hil-install] %s\n' "$*"; }
warn() { printf '[hil-install] WARNING: %s\n' "$*" >&2; }
die()  { printf '[hil-install] ERROR: %s\n' "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    return 1
  fi
}

install_pkg() {
  if have apt-get; then
    run_root env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
    run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  elif have brew; then
    brew install "$@"
  else
    return 1
  fi
}

detect_chrome() {
  local c p
  for c in "${HIL_CHROME:-}" chromium chromium-browser google-chrome google-chrome-stable; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1; then
      command -v "$c"
      return 0
    fi
  done
  for p in \
    /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome \
    /usr/bin/google-chrome-stable /snap/bin/chromium \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
    if [ -x "$p" ]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

# ---- prerequisites ----------------------------------------------------------

if ! have python3; then
  if [ "$SKIP_DEPS" = 0 ]; then
    log "python3 not found; attempting install..."
    install_pkg python3 python3-venv python3-pip || true
  fi
fi
have python3 || die "python3 (3.8+) is required. Install it, then re-run."
PY_SYS="$(command -v python3)"
"$PY_SYS" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' \
  || die "python3 >= 3.8 is required (found $("$PY_SYS" --version 2>&1))."

CHROME_BIN="$(detect_chrome || true)"
if [ -z "$CHROME_BIN" ] && [ "$SKIP_DEPS" = 0 ]; then
  log "Chromium/Chrome not found; attempting install..."
  if have apt-get; then
    run_root env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
    run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y chromium >/dev/null 2>&1 \
      || run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y chromium-browser >/dev/null 2>&1 \
      || true
  elif have brew; then
    brew install --cask chromium >/dev/null 2>&1 \
      || brew install --cask google-chrome >/dev/null 2>&1 \
      || true
  fi
  CHROME_BIN="$(detect_chrome || true)"
fi

if [ -z "$CHROME_BIN" ]; then
  if [ "$CHECK_ONLY" = 1 ]; then
    warn "Chromium/Chrome not found (set HIL_CHROME=/path/to/chrome or install it)"
  else
    die "Chromium/Chrome not found. Install it, or set HIL_CHROME=/path/to/chrome, then re-run."
  fi
fi

XDOTOOL_BIN="$(command -v xdotool || true)"
if [ -z "$XDOTOOL_BIN" ] && [ "$SKIP_DEPS" = 0 ] && [ "$(uname -s)" = "Linux" ]; then
  if have apt-get; then
    run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y xdotool >/dev/null 2>&1 \
      || warn "could not install xdotool (optional: used by 'focus')"
    XDOTOOL_BIN="$(command -v xdotool || true)"
  fi
fi

HAS_SOCKET=0
"$PY_SYS" -c 'import websocket' >/dev/null 2>&1 && HAS_SOCKET=1

if [ "$CHECK_ONLY" = 1 ]; then
  cat <<EOF
HIL toolkit prerequisite check
  version:            $VERSION
  python3:            $PY_SYS
  websocket-client:   $([ "$HAS_SOCKET" = 1 ] && echo present || echo MISSING)
  chromium:           ${CHROME_BIN:-MISSING}
  xdotool:            ${XDOTOOL_BIN:-missing (optional)}
  toolkit prefix:     $PREFIX
  burp home:          $BURP_HOME ($BURP_PROXY)
  caido home:         $CAIDO_HOME ($CAIDO_PROXY)
  bin dir:            $BIN_DIR
  claude integration: $([ "$NO_CLAUDE" = 1 ] && echo disabled || echo enabled)
EOF
  [ -n "$CHROME_BIN" ] && [ "$HAS_SOCKET" = 1 ]
  exit $?
fi

# ---- install directory + isolated python venv ------------------------------

mkdir -p "$PREFIX" "$PREFIX/engines" "$BURP_HOME" "$CAIDO_HOME" "$BIN_DIR"

VENV_DIR="$PREFIX/venv"
if [ "$SKIP_DEPS" = 0 ] || [ ! -x "$VENV_DIR/bin/python3" ]; then
  if ! "$PY_SYS" -m venv --system-site-packages "$VENV_DIR" >/dev/null 2>&1; then
    if [ "$SKIP_DEPS" = 0 ] && have apt-get; then
      run_root env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
      run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv >/dev/null 2>&1 || true
    fi
    "$PY_SYS" -m venv --system-site-packages "$VENV_DIR" >/dev/null 2>&1 || true
  fi
fi

PY_BIN=""
if [ -x "$VENV_DIR/bin/python3" ] && "$VENV_DIR/bin/python3" -c 'import websocket' >/dev/null 2>&1; then
  PY_BIN="$VENV_DIR/bin/python3"
elif "$PY_SYS" -c 'import websocket' >/dev/null 2>&1; then
  PY_BIN="$PY_SYS"
fi

if [ -z "$PY_BIN" ] && [ "$SKIP_DEPS" = 0 ]; then
  log "installing Python package websocket-client..."
  if [ -x "$VENV_DIR/bin/python3" ]; then
    "$VENV_DIR/bin/python3" -m pip install --quiet websocket-client >/dev/null 2>&1 || true
    if "$VENV_DIR/bin/python3" -c 'import websocket' >/dev/null 2>&1; then
      PY_BIN="$VENV_DIR/bin/python3"
    fi
  fi
  if [ -z "$PY_BIN" ]; then
    "$PY_SYS" -m pip install --user --break-system-packages websocket-client >/dev/null 2>&1 \
      || "$PY_SYS" -m pip install --user websocket-client >/dev/null 2>&1 \
      || true
    if "$PY_SYS" -c 'import websocket' >/dev/null 2>&1; then
      PY_BIN="$PY_SYS"
    fi
  fi
  if [ -z "$PY_BIN" ] && have apt-get; then
    run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y python3-websocket >/dev/null 2>&1 || true
    if "$PY_SYS" -c 'import websocket' >/dev/null 2>&1; then
      PY_BIN="$PY_SYS"
    fi
  fi
fi

[ -n "$PY_BIN" ] || die "Missing Python package websocket-client. Run: pip3 install websocket-client (or remove --skip-deps)."

# ---- install engines -------------------------------------------------------

cp "$PAYLOAD_DIR/engines/hil_browser_burp.py" "$PREFIX/engines/hil_browser_burp.py"
cp "$PAYLOAD_DIR/engines/hil_browser_caido.py" "$PREFIX/engines/hil_browser_caido.py"
chmod 755 "$PREFIX/engines/hil_browser_burp.py" "$PREFIX/engines/hil_browser_caido.py"

# ---- per-backend configs (preserve existing files) -------------------------

write_config_if_missing() {
  local cfg="$1" proxy="$2"
  if [ -f "$cfg" ]; then
    log "keeping existing config: $cfg"
    return 0
  fi
  "$PY_BIN" - "$cfg" "$CHROME_BIN" "$proxy" <<'PY'
import json, sys
cfg, chrome, proxy = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg, "w") as f:
    json.dump({
        "chrome": chrome,
        "proxy": proxy,
        "proxy_bypass": "127.0.0.1;localhost",
        "headers": [],
    }, f, indent=2)
PY
  log "wrote default config: $cfg ($proxy)"
}

write_config_if_missing "$BURP_HOME/config.json" "$BURP_PROXY"
write_config_if_missing "$CAIDO_HOME/config.json" "$CAIDO_PROXY"

# ---- launcher wrappers -----------------------------------------------------

"$PY_BIN" - "$BIN_DIR" "$PREFIX/engines" "$PY_BIN" "$BURP_HOME" "$CAIDO_HOME" <<'PY'
import os, shlex, sys
bin_dir, engines, py, burp_home, caido_home = sys.argv[1:6]
items = [
    ("hil-burp", "hil_browser_burp.py", burp_home),
    ("hil-caido", "hil_browser_caido.py", caido_home),
]
template = """#!/bin/sh
# {name} - HIL browser launcher (installed by hil-plugin installer)
if [ -z "${{HIL_HOME:-}}" ]; then
  HIL_HOME={home}
fi
export HIL_HOME
exec {py} {engine} "$@"
"""
for name, engine, home in items:
    engine_path = os.path.join(engines, engine)
    path = os.path.join(bin_dir, name)
    with open(path, "w") as f:
        f.write(template.format(
            name=name,
            home=shlex.quote(home),
            py=shlex.quote(py),
            engine=shlex.quote(engine_path),
        ))
    os.chmod(path, 0o755)
PY

# ---- Claude Code integration (standalone install path) ---------------------

CLAUDE_COPIED=0
if [ "$NO_CLAUDE" = 0 ] && { [ -d "$HOME/.claude" ] || have claude; }; then
  ALREADY_PLUGIN=0
  if [ -f "$HOME/.claude/plugins/installed_plugins.json" ] && grep -q '"hil-browser@' "$HOME/.claude/plugins/installed_plugins.json" 2>/dev/null; then
    ALREADY_PLUGIN=1
  fi
  case "$SCRIPT_DIR" in
    */.claude/plugins/*) ALREADY_PLUGIN=1 ;;
  esac
  if [ "$ALREADY_PLUGIN" = 1 ]; then
    log "Claude Code plugin already provides hil-browser skill/commands; skipping standalone copy"
  else
    mkdir -p "$HOME/.claude/skills/hil-browser" "$HOME/.claude/commands"
    cp "$SCRIPT_DIR/skills/hil-browser/SKILL.md" "$HOME/.claude/skills/hil-browser/SKILL.md"
    cp "$SCRIPT_DIR/commands/hil-setup.md" "$HOME/.claude/commands/hil-setup.md"
    cp "$SCRIPT_DIR/commands/hil-burp.md" "$HOME/.claude/commands/hil-burp.md"
    cp "$SCRIPT_DIR/commands/hil-caido.md" "$HOME/.claude/commands/hil-caido.md"
    CLAUDE_COPIED=1
    log "installed Claude Code skill (hil-browser) and commands (/hil-burp, /hil-caido, /hil-setup) into ~/.claude"
  fi
fi

# ---- PATH check ------------------------------------------------------------

PATH_NOTE=""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    RC="$HOME/.bashrc"
    if [ -d "$HOME" ]; then
      if ! grep -qF '# hil-toolkit bin' "$RC" 2>/dev/null; then
        printf '\n# hil-toolkit bin\nexport PATH="%s:$PATH"\n' "$BIN_DIR" >> "$RC" 2>/dev/null || true
      fi
    fi
    PATH_NOTE="NOTE: $BIN_DIR is not in the current PATH. Open a new shell or run: export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac

# ---- self-test -------------------------------------------------------------

"$PY_BIN" "$PREFIX/engines/hil_browser_burp.py" --help >/dev/null || die "hil-burp engine self-test failed"
"$PY_BIN" "$PREFIX/engines/hil_browser_caido.py" --help >/dev/null || die "hil-caido engine self-test failed"

cat <<EOF
[hil-install] installed HIL browser toolkit v$VERSION

  hil-burp  -> $BIN_DIR/hil-burp   proxy $BURP_PROXY   HIL_HOME=$BURP_HOME
  hil-caido -> $BIN_DIR/hil-caido  proxy $CAIDO_PROXY  HIL_HOME=$CAIDO_HOME
  engines   -> $PREFIX/engines/ (python: $PY_BIN)
  chromium  -> $CHROME_BIN
  claude    -> $([ "$CLAUDE_COPIED" = 1 ] && echo "skill+commands copied to ~/.claude" || echo "plugin-managed or disabled")

Next steps:
  1) Ensure Burp (default 127.0.0.1:8080) or Caido (default 127.0.0.1:8081) is running.
  2) Edit the backend config.json for your engagement headers/scope (headers start empty).
  3) Create a fail-closed scope.json, then:
       hil-caido start --profile A https://target.example/ --scope scope.json
       hil-burp  start --profile A https://target.example/ --scope scope.json
  4) In Claude Code: use the hil-browser skill or /hil-burp, /hil-caido, /hil-setup.
  5) Per-engagement isolated state: set HIL_HOME=<engagement-dir> before running.
EOF
[ -n "$PATH_NOTE" ] && printf '%s\n' "$PATH_NOTE"
exit 0
