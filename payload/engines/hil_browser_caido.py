#!/usr/bin/env python3
"""Human-in-the-loop browser harness for authorized web-app testing (target-agnostic).

Design
------
  human  -> drives a visible Chromium window (WSLg), **through a proxy (Burp :8080)**
  agent  -> attaches to the same browser over the Chrome DevTools Protocol:
            snapshots, DOM/JS eval, cookies, storage, screenshots, waits, in-page fetch
  burp   -> sees 100% of the traffic for raw replay/history via the Burp MCP

The proxy is the integration point: the browser is launched with
`--proxy-server=<proxy>`, so manual UI traffic is captured with zero hooks.
A generated MV3 extension injects per-engagement headers (e.g. a required
research header) into matching domains and blocks out-of-scope navigation /
XHR/fetch via declarativeNetRequest.

Key patterns
------------
  * human completes OTP/magic-link/UI; agent observes with CDP.
  * `capture` hooks XHR/fetch and learns the app's **live** Authorization token.
  * `inpage` reuses that token for an in-page fetch — no CORS, no token copy,
    and the request still lands in Burp. This is how token-rotating SPAs are tested.
  * `handoff` injects an in-page prompt, blocks until the human finishes (or a
    timeout), and resumes across repeated invocations without leaking typed secrets.

HIL_HOME can override the state/config/profile directory (defaults to script dir).
"""
import argparse, base64, contextlib, copy, fcntl, glob, hashlib, hmac, json, os, re
import secrets, shutil, socket, struct, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import websocket

HERE = os.environ.get("HIL_HOME") or os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "state.json")
STATE_LOCK = os.path.join(HERE, ".state.lock")
AUDIT = os.path.join(HERE, "audit.jsonl")
HANDOFFS = os.path.join(HERE, "handoffs")
RATE_FILE = os.path.join(HERE, "rate.json")
PAUSE_FILE = os.path.join(HERE, ".paused")
LOGS = os.path.join(HERE, "logs")
ARTIFACTS = os.path.join(HERE, "artifacts")
CHECKPOINTS = os.path.join(HERE, "checkpoints")
EXT_RUNTIME = os.path.join(HERE, "ext-runtime")
CONFIG_DEFAULT = os.path.join(HERE, "config.json")
CHROME_DEFAULT = "/usr/bin/chromium"
PROXY_DEFAULT = "http://127.0.0.1:8080"
DEFAULT_PORT = 9222

ALL_RESOURCE_TYPES = ["main_frame", "sub_frame", "xmlhttprequest", "script", "stylesheet",
                      "image", "font", "object", "ping", "csp_report", "media",
                      "websocket", "other"]
BLOCK_RESOURCE_TYPES = ["main_frame", "sub_frame", "xmlhttprequest"]
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

SENSITIVE_PARAM_RE = re.compile(
    r"(token|code|email_hash|key|session|auth|state|nonce|sig|signature|password|"
    r"passwd|pwd|otp|secret|credential|magic|reset|verify|assertion|ticket|"
    r"cookie|bearer|jwt|access|refresh|id_token)", re.I)
SENSITIVE_HEADER_RE = re.compile(
    r"(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|"
    r"x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session|session|"
    r"token|secret|password|key|sig|auth)", re.I)


def log(msg):
    print(msg, file=sys.stderr)


# ----------------------------- errors --------------------------------------

class HilError(Exception):
    """Typed CLI error rendered as JSON and a non-zero exit code."""
    def __init__(self, error, detail=None, extra=None, exit_code=2):
        super().__init__(detail or error)
        self.error = error
        self.detail = detail
        self.extra = extra or {}
        self.exit_code = exit_code


class CDPError(HilError):
    def __init__(self, kind, detail):
        super().__init__("cdp_" + kind, detail)


class CDPEvalError(HilError):
    def __init__(self, detail):
        super().__init__("eval_error", detail)


# ----------------------------- redaction -----------------------------------

def _is_sensitive_param(name):
    return bool(SENSITIVE_PARAM_RE.search(str(name or "")))


def redact_url(url):
    """Redact sensitive query parameter values and any fragment in a URL."""
    if not isinstance(url, str) or not url:
        return url
    try:
        sp = urllib.parse.urlsplit(url)
    except Exception:
        return url
    if not sp.scheme and not sp.netloc:
        return url
    netloc = sp.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            u, _ = userinfo.split(":", 1)
            netloc = u + ":[REDACTED]@" + host
    query = sp.query
    if sp.query:
        pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
        if pairs:
            out = [(k, "[REDACTED]" if _is_sensitive_param(k) else v) for k, v in pairs]
            query = urllib.parse.urlencode(out, safe="[]")
    frag = "[REDACTED]" if sp.fragment else ""
    return urllib.parse.urlunsplit((sp.scheme, netloc, sp.path, query, frag))


def recovery_url(url):
    """URL safe to auto-navigate to on recovery (never a one-time/redacted URL)."""
    if not isinstance(url, str) or not url:
        return "about:blank"
    try:
        sp = urllib.parse.urlsplit(url)
    except Exception:
        return "about:blank"
    if sp.scheme not in ("http", "https"):
        return url
    pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if sp.query else []
    sensitive = (bool(sp.fragment) or "REDACTED" in url or "%5BREDACTED%5D" in url
                 or any(_is_sensitive_param(k) for k, _ in pairs))
    if sensitive:
        return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    return url


def redact_text(text):
    """Redact URLs, auth headers and key=value secrets embedded in arbitrary text."""
    if not isinstance(text, str):
        return text
    s = re.sub(r"https?://[^\s\"'<>]+", lambda m: redact_url(m.group(0)), text)
    s = re.sub(
        r"(?i)((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|"
        r"access_token|refresh_token|id_token|token|password|otp|secret)\s*[\"']?\s*[:=]\s*"
        r"[\"']?)(?:(?:Bearer|Basic)\s+)?([^\"'\s,&}]+)",
        r"\1[REDACTED]", s)
    s = re.sub(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{4,}", r"\1[REDACTED]", s)
    s = re.sub(
        r"(?i)\b(token|code|email_hash|key|session|auth|state|nonce|sig|signature|password|otp)"
        r"=([^&\s\"']+)", r"\1=[REDACTED]", s)
    return s


def redact_header_value(name, value):
    if SENSITIVE_HEADER_RE.search(str(name or "")):
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_headers_dict(headers, include_secrets=False):
    if not isinstance(headers, dict):
        return headers
    if include_secrets:
        return dict(headers)
    return {k: redact_header_value(k, v) for k, v in headers.items()}


def redact_header_string(s, include_secrets=False):
    """Redact a single 'Name: value' header string."""
    if include_secrets or not isinstance(s, str):
        return s
    if ":" in s:
        k, v = s.split(":", 1)
        if SENSITIVE_HEADER_RE.search(k.strip()):
            return k + ": [REDACTED]"
    return s


def redact_set_cookie(sc, include_secrets=False):
    if include_secrets or not isinstance(sc, str):
        return sc
    lines = sc.split("\n")
    out = []
    for line in lines:
        parts = line.split(";")
        if parts:
            first = parts[0]
            if "=" in first:
                name = first.split("=", 1)[0]
                parts[0] = name + "=[REDACTED]"
            else:
                parts[0] = "[REDACTED]"
        out.append(";".join(parts))
    return "\n".join(out)


def redact_record(rec):
    """Recursively redact watch/trace records."""
    if isinstance(rec, list):
        return [redact_record(x) for x in rec]
    if isinstance(rec, str):
        return redact_text(rec)
    if not isinstance(rec, dict):
        return rec
    out = {}
    for k, v in rec.items():
        kl = str(k).lower()
        if kl in ("url", "page_url", "submit_url") and isinstance(v, str):
            out[k] = redact_url(v)
        elif kl == "setcookie" and isinstance(v, str):
            out[k] = redact_set_cookie(v)
        elif kl == "headers" and isinstance(v, (dict, str)):
            if isinstance(v, dict):
                out[k] = redact_headers_dict(v)
            else:
                out[k] = redact_header_string(v)
        elif (SENSITIVE_HEADER_RE.search(kl) and not kl.startswith("x-")) or kl in (
                "authorization", "cookie", "set-cookie", "proxy-authorization"):
            out[k] = "[REDACTED]"
        elif kl in ("input", "value", "otp", "code") and isinstance(v, str):
            # Never let a typed secret propagate through a timeline.
            out[k] = "[REDACTED]" if v else v
        elif isinstance(v, (dict, list)):
            out[k] = redact_record(v)
        elif isinstance(v, str):
            out[k] = redact_text(v)
        else:
            out[k] = v
    return out


_AUDIT_SECRET_FLAGS = {"--token"}
_AUDIT_HEADER_FLAGS = {"--header"}


def redact_argv(argv):
    out = []
    redact_next = None
    for tok in argv:
        if redact_next == "secret":
            out.append("[REDACTED]")
            redact_next = None
            continue
        if redact_next == "header":
            out.append(redact_header_string(tok))
            redact_next = None
            continue
        if tok in _AUDIT_SECRET_FLAGS:
            out.append(tok)
            redact_next = "secret"
            continue
        if tok in _AUDIT_HEADER_FLAGS:
            out.append(tok)
            redact_next = "header"
            continue
        if tok.startswith("--token="):
            out.append("--token=[REDACTED]")
            continue
        if tok.startswith("--header="):
            out.append("--header=" + redact_header_string(tok.split("=", 1)[1]))
            continue
        if re.match(r"^(https?|wss?)://", tok, re.I):
            out.append(redact_url(tok))
            continue
        if tok.startswith("-"):
            out.append(tok)
        else:
            out.append(redact_text(tok))
    return out


# ----------------------------- JSON fitting --------------------------------

def _string_paths(obj, path=()):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _string_paths(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _string_paths(v, path + (i,))


def _set_path(obj, path, val):
    cur = obj
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = val


def fit_json(obj, limit, indent=1):
    """Return a copy of obj whose JSON serialization fits within `limit` chars.

    Truncates underlying strings (never the serialized JSON text) so the result is
    always valid JSON.
    """
    if not limit or limit <= 0:
        return obj
    o = copy.deepcopy(obj)
    if len(json.dumps(o, indent=indent)) <= limit:
        return o
    for _ in range(10000):
        s = json.dumps(o, indent=indent)
        if len(s) <= limit:
            return o
        excess = len(s) - limit
        strings = list(_string_paths(o))
        if strings:
            path, val = max(strings, key=lambda x: len(x[1]))
            if len(val) == 0:
                break
            newlen = max(0, len(val) - max(excess, 1))
            newval = ("…" if newlen >= 1 else "")
            if newlen > 1:
                newval = val[:newlen - 1] + "…"
            _set_path(o, path, newval)
            continue
        # No strings left: drop list items / dict keys from the end.
        if isinstance(o, list) and o:
            o.pop()
            continue
        if isinstance(o, dict) and o:
            o.pop(list(o.keys())[-1])
            continue
        break
    # Fallback for extremely small limits: compact JSON or minimal valid object.
    s = json.dumps(o, separators=(",", ":"))
    if len(s) <= limit:
        return o
    if isinstance(obj, dict):
        for key in list(obj.keys())[:1]:
            cand = {key: "…"}
            if len(json.dumps(cand, separators=(",", ":"))) <= limit:
                return cand
    return "…" if limit >= 3 else ""


# ----------------------------- file/state ----------------------------------

def _secure_chmod(path, mode=0o600):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def atomic_write_bytes(path, data, mode=0o600):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def secure_write_json(path, obj, mode=0o600, indent=1):
    atomic_write_bytes(path, json.dumps(obj, indent=indent).encode("utf-8"), mode)


def secure_write_text(path, text, mode=0o600):
    atomic_write_bytes(path, text.encode("utf-8"), mode)


@contextlib.contextmanager
def state_lock():
    os.makedirs(HERE, exist_ok=True)
    fd = os.open(STATE_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        _secure_chmod(STATE_LOCK, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(s):
    secure_write_json(STATE, s, 0o600, indent=1)


def load_config(path=None):
    """Per-deployment config. Falls back to sane defaults."""
    cfg = {"chrome": CHROME_DEFAULT, "proxy": PROXY_DEFAULT,
           "proxy_bypass": "127.0.0.1;localhost", "headers": []}
    p = path or CONFIG_DEFAULT
    if os.path.exists(p):
        with open(p) as f:
            cfg.update(json.load(f))
    cfg["_config_path"] = os.path.abspath(p)
    return cfg


# ----------------------------- scope ---------------------------------------

def _parse_scope_pattern(entry):
    if not isinstance(entry, str):
        return None
    s = entry.strip()
    if not s:
        return None
    scheme = None
    rest = s
    if "://" in s:
        scheme, rest = s.split("://", 1)
        scheme = scheme.lower()
        if scheme in ("*", "any"):
            scheme = None
    path_prefix = ""
    if "/" in rest:
        rest, pp = rest.split("/", 1)
        path_prefix = "/" + pp
    hostpart = rest
    port = None
    if hostpart.startswith("["):
        end = hostpart.find("]")
        if end != -1:
            host = hostpart[1:end].lower()
            tail = hostpart[end + 1:]
            if tail.startswith(":") and tail[1:].isdigit():
                port = int(tail[1:])
            hostpart = host
    if ":" in hostpart and not hostpart.startswith("["):
        hp, pp = hostpart.rsplit(":", 1)
        if pp.isdigit():
            hostpart, port = hp, int(pp)
    host = hostpart.lower().rstrip(".")
    if not host:
        return None
    if host.startswith("*."):
        kind, base = "wild", host[2:]
    elif host == "*":
        kind, base = "any", "*"
    else:
        kind, base = "exact", host
    return {"scheme": scheme, "host_kind": kind, "host": base,
            "port": port, "path": path_prefix}


def _scope_pattern_matches(p, sp):
    if not p:
        return False
    url_scheme = (sp.scheme or "").lower()
    url_host = (sp.hostname or "").lower().rstrip(".")
    try:
        url_port = sp.port
    except ValueError:
        url_port = None
    if p["scheme"] and p["scheme"] != url_scheme:
        return False
    if p["host_kind"] == "exact":
        if url_host != p["host"]:
            return False
    elif p["host_kind"] == "wild":
        if not (url_host.endswith("." + p["host"]) and url_host != p["host"]):
            return False
    # host_kind == any matches any host
    if p["port"] is not None:
        if url_port is None:
            url_port = 443 if url_scheme == "https" else (80 if url_scheme == "http" else None)
        if url_port != p["port"]:
            return False
    if p["path"]:
        if not (sp.path or "/").startswith(p["path"]):
            return False
    return True


class Scope:
    def __init__(self, include, exclude, path=None, configured=True):
        self.include = list(include or [])
        self.exclude = list(exclude or [])
        self.path = path
        self.configured = configured
        self.include_patterns = [p for p in (_parse_scope_pattern(x) for x in self.include) if p]
        self.exclude_patterns = [p for p in (_parse_scope_pattern(x) for x in self.exclude) if p]

    def check(self, url):
        if not isinstance(url, str) or not url:
            return False, "invalid_url"
        if url == "about:blank":
            return True, "about_blank"
        try:
            sp = urllib.parse.urlsplit(url)
        except Exception:
            return False, "invalid_url"
        scheme = (sp.scheme or "").lower()
        if scheme not in ("http", "https"):
            return False, "unsupported_scheme"
        if not self.configured:
            return False, "no_scope_configured"
        if not any(_scope_pattern_matches(p, sp) for p in self.include_patterns):
            return False, "not_in_scope"
        if any(_scope_pattern_matches(p, sp) for p in self.exclude_patterns):
            return False, "excluded"
        return True, "in_scope"

    def describe(self):
        return {"configured": self.configured, "path": self.path,
                "include": self.include, "exclude": self.exclude}


def _resolve_scope_source(scope_arg=None, config_path=None, state_entry=None):
    if scope_arg:
        return ("path", scope_arg, None)
    if state_entry and state_entry.get("scope"):
        return ("path", state_entry["scope"], None)
    cfg = load_config(config_path)
    sc = cfg.get("scope")
    if isinstance(sc, dict):
        return ("dict", None, sc)
    if isinstance(sc, str):
        if os.path.isabs(sc):
            return ("path", sc, None)
        base = os.path.dirname(cfg.get("_config_path") or CONFIG_DEFAULT)
        return ("path", os.path.join(base, sc), None)
    return ("none", None, None)


def load_scope(scope_arg=None, config_path=None, state_entry=None):
    kind, path, obj = _resolve_scope_source(scope_arg, config_path, state_entry)
    if kind == "none":
        return Scope([], [], path=None, configured=False)
    if kind == "dict":
        data = obj
    else:
        if not path or not os.path.exists(path):
            raise HilError("scope_invalid", f"scope file not found: {path}")
        try:
            with open(path) as f:
                data = json.load(f)
        except Exception as e:
            raise HilError("scope_invalid", f"scope file unreadable: {e}")
    if not isinstance(data, dict):
        raise HilError("scope_invalid", "scope file must be a JSON object")
    inc = data.get("include")
    exc = data.get("exclude")
    if inc is None:
        inc = []
    if exc is None:
        exc = []
    if not isinstance(inc, list) or not isinstance(exc, list):
        raise HilError("scope_invalid", "scope include/exclude must be arrays")
    return Scope(inc, exc, path=(os.path.abspath(path) if path else None), configured=True)


def enforce_scope(args, url, state_entry=None):
    scope = load_scope(getattr(args, "scope", None), getattr(args, "config", None), state_entry)
    ok, reason = scope.check(url)
    if not ok:
        ru = redact_url(url)
        raise HilError("out_of_scope", f"{reason}: {ru}",
                       {"url": ru, "reason": reason}, exit_code=2)
    return scope


# ----------------------------- extension -----------------------------------

def _scope_scheme_filter(scheme):
    if scheme == "http":
        return "|http://"
    if scheme == "https":
        return "|https://"
    return "|http"


def build_ext(profile, headers, scope=None):
    """Generate a per-profile MV3 extension: header injection + DNR scope blocking.

    Returns the extension dir, or None when nothing needs to be installed.
    Static subresources (images/scripts/etc.) are not blocked so pages still render.
    """
    validate_profile(profile)
    headers = [h for h in (headers or []) if h.get("name")]
    header_rules = []
    hosts = []
    rid = 1
    for h in headers:
        domains = h.get("domains") or ["*"]
        for d in domains:
            cond = {"urlFilter": "||" + d if d != "*" else "*",
                    "resourceTypes": ALL_RESOURCE_TYPES}
            header_rules.append({"id": rid, "priority": 1,
                                 "action": {"type": "modifyHeaders",
                                            "requestHeaders": [{"header": h["name"],
                                                                "operation": "set",
                                                                "value": h.get("value", "")}]},
                                 "condition": cond})
            rid += 1
            hosts.append("<all_urls>" if d == "*" else "*://*." + d + "/*")

    block_rules = []
    brid = 1001
    include_entries = scope.include if (scope and scope.configured) else []
    excludes = scope.exclude if (scope and scope.configured) else []
    allow_domains = []
    allow_all = False
    for entry in include_entries:
        p = _parse_scope_pattern(entry)
        if not p:
            continue
        if p["host_kind"] == "any":
            allow_all = True
        else:
            allow_domains.append(p["host"])
    if not allow_all:
        cond = {"urlFilter": "|http", "resourceTypes": BLOCK_RESOURCE_TYPES}
        if allow_domains:
            cond["excludedRequestDomains"] = sorted(set(allow_domains))
        block_rules.append({"id": brid, "priority": 2,
                            "action": {"type": "block"}, "condition": cond})
        brid += 1
    for entry in excludes:
        p = _parse_scope_pattern(entry)
        if not p:
            continue
        cond = {"urlFilter": _scope_scheme_filter(p["scheme"]),
                "resourceTypes": BLOCK_RESOURCE_TYPES}
        if p["host_kind"] == "exact" or p["host_kind"] == "wild":
            cond["requestDomains"] = [p["host"]]
        # Port/path-specific excludes are enforced by the CLI scope check.
        block_rules.append({"id": brid, "priority": 10,
                            "action": {"type": "block"}, "condition": cond})
        brid += 1

    if not header_rules and not block_rules:
        return None
    ext_dir = os.path.join(EXT_RUNTIME, profile)
    os.makedirs(ext_dir, exist_ok=True)
    _secure_chmod(ext_dir, 0o700)
    _secure_chmod(EXT_RUNTIME, 0o700)
    rule_resources = []
    if header_rules:
        secure_write_json(os.path.join(ext_dir, "rules.json"), header_rules, 0o600, indent=1)
        rule_resources.append({"id": "scope_headers", "enabled": True, "path": "rules.json"})
    else:
        try:
            os.unlink(os.path.join(ext_dir, "rules.json"))
        except OSError:
            pass
    if block_rules:
        secure_write_json(os.path.join(ext_dir, "scope_rules.json"), block_rules, 0o600, indent=1)
        rule_resources.append({"id": "scope_block", "enabled": True, "path": "scope_rules.json"})
        hosts.append("<all_urls>")
    else:
        try:
            os.unlink(os.path.join(ext_dir, "scope_rules.json"))
        except OSError:
            pass
    manifest = {
        "manifest_version": 3,
        "name": "HIL Scope Headers",
        "version": "1.0",
        "permissions": ["declarativeNetRequest"],
        "host_permissions": sorted(set(hosts)),
        "declarative_net_request": {"rule_resources": rule_resources},
    }
    secure_write_json(os.path.join(ext_dir, "manifest.json"), manifest, 0o600, indent=1)
    return ext_dir


# ----------------------------- CDP -----------------------------------------

def http_json(url, method="GET"):
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=30, suppress_origin=True)
        self.i = 0

    def call(self, method, params=None):
        self.i += 1
        mid = self.i
        try:
            self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        except websocket.WebSocketTimeoutException as e:
            raise CDPError("timeout", f"{method}: {e}")
        except (websocket.WebSocketConnectionClosedException, ConnectionError, OSError) as e:
            raise CDPError("closed", f"{method}: {e}")
        while True:
            try:
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException as e:
                raise CDPError("timeout", f"{method}: {e}")
            except (websocket.WebSocketConnectionClosedException, ConnectionError, OSError) as e:
                raise CDPError("closed", f"{method}: {e}")
            if raw is None or raw == "":
                raise CDPError("closed", f"{method}: connection closed")
            try:
                msg = json.loads(raw)
            except Exception as e:
                raise CDPError("invalid_response", f"{method}: {e}")
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    err = msg["error"]
                    if isinstance(err, dict):
                        detail = err.get("message") or json.dumps(err)
                    else:
                        detail = str(err)
                    raise CDPError("command_error", f"{method}: {detail}")
                return msg.get("result", {})

    def eval(self, expr, context_id=None):
        params = {"expression": expr, "returnByValue": True, "awaitPromise": True}
        if context_id is not None:
            params["contextId"] = context_id
        r = self.call("Runtime.evaluate", params)
        if "exceptionDetails" in r:
            ed = r["exceptionDetails"] or {}
            desc = ((ed.get("exception") or {}).get("description") or ed.get("text") or str(ed))
            raise CDPEvalError(str(desc)[:1000])
        return r.get("result", {}).get("value")

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


# ----------------------------- profiles/pids/ports -------------------------

def validate_profile(name):
    if not isinstance(name, str) or not PROFILE_RE.match(name) or name in (".", ".."):
        raise HilError("invalid_profile", f"invalid profile name: {name!r}",
                       {"profile": name})
    return name


def profile_dir(name):
    validate_profile(name)
    return os.path.join(HERE, f"{name}-profile")


def ensure_profile(name):
    prof = profile_dir(name)
    os.makedirs(prof, exist_ok=True)
    _secure_chmod(prof, 0o700)
    os.makedirs(LOGS, exist_ok=True)
    return prof


def port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", int(port)))
        return True
    except OSError:
        return False
    finally:
        s.close()


LEGACY_PORTS = [10222, 10333, 10444, 10555, 10666, 10777]


def _candidate_ports():
    seen = set()
    for p in LEGACY_PORTS:
        if p not in seen:
            seen.add(p)
            yield p
    for p in range(10222, 10423):
        if p not in seen:
            seen.add(p)
            yield p


def port_for(profile, port=None, exclude=()):
    tried = set(exclude)
    if port:
        if port not in tried and port_free(port):
            return port
        tried.add(port)
    for p in _candidate_ports():
        if p in tried:
            continue
        if port_free(p):
            return p
    raise HilError("no_free_port", "no free CDP port in 10222-10422 / legacy range")


def alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def _proc_cmdline(pid):
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as f:
            data = f.read()
        return [x.decode("utf-8", "replace") for x in data.split(b"\0") if x]
    except Exception:
        return []


def pid_matches_profile(pid, prof_dir):
    if not pid or not alive(pid):
        return False
    argv = _proc_cmdline(pid)
    if not argv:
        return False
    exe = os.path.basename(argv[0]).lower()
    if "chrom" not in exe and "chrom" not in " ".join(argv).lower():
        return False
    target = os.path.realpath(prof_dir)
    for a in argv:
        if a.startswith("--user-data-dir="):
            v = a.split("=", 1)[1]
            try:
                if os.path.realpath(v) == target:
                    return True
            except Exception:
                pass
    return False


def _listening_inodes(port):
    inodes = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    local, st, inode = cols[1], cols[3], cols[9]
                    if st != "0A":
                        continue
                    try:
                        _, phex = local.rsplit(":", 1)
                        lp = int(phex, 16)
                    except Exception:
                        continue
                    if lp == int(port):
                        inodes.add(inode)
        except OSError:
            continue
    return inodes


def port_owned_by(pid, port):
    if not pid or not port:
        return False
    inodes = _listening_inodes(port)
    if not inodes:
        return False
    fd_dir = f"/proc/{int(pid)}/fd"
    try:
        for name in os.listdir(fd_dir):
            try:
                link = os.readlink(os.path.join(fd_dir, name))
            except OSError:
                continue
            if link.startswith("socket:[") and link[len("socket:["):-1] in inodes:
                return True
    except OSError:
        return False
    return False


def entry_alive(name, s):
    if not isinstance(s, dict):
        return False
    pid = s.get("pid")
    prof = s.get("profile_dir") or profile_dir(name)
    return bool(pid) and alive(pid) and pid_matches_profile(pid, prof)


def entry_status(name, s):
    if not isinstance(s, dict):
        return "dead"
    pid = s.get("pid")
    prof = s.get("profile_dir") or profile_dir(name)
    if not pid or not alive(pid):
        return "dead"
    if not pid_matches_profile(pid, prof):
        return "pid_mismatch"
    if not port_owned_by(pid, s.get("port")):
        return "port_mismatch"
    return "ok"


def _terminate_own_process(pid, prof_dir, wait=3.0):
    """Stop a verified chromium process for this profile (never an unrelated PID)."""
    if not pid_matches_profile(pid, prof_dir):
        return False
    try:
        os.killpg(os.getpgid(pid), 15)
    except Exception:
        try:
            os.kill(pid, 15)
        except Exception:
            pass
    deadline = time.time() + wait
    while time.time() < deadline:
        if not alive(pid):
            return True
        time.sleep(0.1)
    if pid_matches_profile(pid, prof_dir):
        try:
            os.killpg(os.getpgid(pid), 9)
        except Exception:
            try:
                os.kill(pid, 9)
            except Exception:
                pass
    deadline = time.time() + 2
    while time.time() < deadline:
        if not alive(pid):
            break
        time.sleep(0.1)
    return True


def get_targets(port):
    return http_json(f"http://127.0.0.1:{port}/json/list")


def pick_page(port, idx=0, match=None, target=None):
    pages = [t for t in get_targets(port) if t.get("type") == "page"
             and not t.get("url", "").startswith("devtools://")]
    if target:
        for t in pages:
            if t.get("id") == target:
                return t
        raise HilError("target_not_found", f"no page target with id {target}")
    if match:
        matched = [t for t in pages if match in (t.get("url") or "")
                   or match in (t.get("title") or "")]
        if not matched:
            raise HilError("target_not_found", f"no page target matching {match!r}")
        return matched[0]
    if not pages:
        raise HilError("no_page_target", "no page targets; open a URL first")
    return pages[min(idx, len(pages) - 1)]


def connect(port, idx=0, want_browser=False, match=None, target=None):
    if want_browser:
        v = http_json(f"http://127.0.0.1:{port}/json/version")
        return CDP(v["webSocketDebuggerUrl"])
    t = pick_page(port, idx, match=match, target=target)
    return CDP(t["webSocketDebuggerUrl"])


def connect_args(args, port, idx=None, want_browser=False):
    return connect(port, getattr(args, "idx", 0) if idx is None else idx,
                   want_browser=want_browser,
                   match=getattr(args, "match", None),
                   target=getattr(args, "target", None))


def _kill_entry_if_owned(name, s):
    if entry_alive(name, s):
        _terminate_own_process(s.get("pid"), s.get("profile_dir") or profile_dir(name))


def _start_locked(args):
    """Start a profile. Caller must hold state_lock(). Returns info dict."""
    name = validate_profile(args.profile)
    st = load_state()
    prev = st.get(name)
    if prev:
        if entry_alive(name, prev):
            if port_owned_by(prev.get("pid"), prev.get("port")):
                raise HilError("already_running",
                               f"profile '{name}' already running pid={prev['pid']}")
            # Own browser process is alive but its CDP port is not owned; recover.
            _kill_entry_if_owned(name, prev)
            time.sleep(0.2)
        # pid_mismatch/dead entries are replaced (never kill an unrelated PID)
    prof = ensure_profile(name)
    url = (getattr(args, "url_opt", None) or getattr(args, "url_pos", None)
           or getattr(args, "url", None) or "about:blank")
    cfg = load_config(getattr(args, "config", None))
    no_proxy = bool(getattr(args, "no_proxy", False))
    proxy = None if no_proxy else (getattr(args, "proxy", None) or cfg.get("proxy"))
    scope_arg = getattr(args, "scope", None)
    scope = load_scope(scope_arg, getattr(args, "config", None),
                       prev if (prev and not scope_arg) else None)
    ok, reason = scope.check(url)
    if not ok:
        ru = redact_url(url)
        raise HilError("out_of_scope", f"{reason}: {ru}",
                       {"url": ru, "reason": reason}, exit_code=2)
    ext_dir = build_ext(name, cfg.get("headers") or [], scope)
    preferred = getattr(args, "port", None)
    tried = set()
    p = None
    port = None
    ver = None
    last_err = None
    for attempt in range(8):
        try:
            port = port_for(name, preferred if attempt == 0 else None, tried)
        except HilError as e:
            last_err = e.detail
            break
        tried.add(port)
        cmd = [
            cfg.get("chrome") or CHROME_DEFAULT,
            "--no-sandbox", "--disable-dev-shm-usage",
            f"--remote-debugging-port={port}",
            "--remote-allow-origins=*",
            f"--user-data-dir={prof}",
            "--ignore-certificate-errors",
            "--no-first-run", "--no-default-browser-check",
            "--disable-blink-features=AutomationControlled",
            "--disable-features=Translate,MediaRouter",
            # Keep captcha/widget timers and popups reliable when the HIL window
            # is unfocused, occluded, or behind the terminal.
            "--disable-background-timer-throttling",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            "--disable-popup-blocking",
            # Keep WebRTC on the configured proxy so IP/network signals are
            # consistent with the proxied HTTP traffic (no direct UDP leak).
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--window-size=1280,900",
            "--lang=en-US",
        ]
        if proxy:
            cmd += [f"--proxy-server={proxy}",
                    f"--proxy-bypass-list={cfg.get('proxy_bypass', '127.0.0.1;localhost')}"]
        if ext_dir:
            cmd += ["--load-extension=" + ext_dir,
                    "--disable-extensions-except=" + ext_dir]
        # Launch blank and navigate after CDP is up: the header extension needs a
        # moment to register its static rules, otherwise the very first document
        # request can escape without the required header.
        cmd.append("about:blank")
        log("launching: " + " ".join(cmd))
        os.makedirs(LOGS, exist_ok=True)
        logf = open(os.path.join(LOGS, f"{name}.log"), "ab")
        try:
            p = subprocess.Popen(cmd, stdout=logf, stderr=logf, start_new_session=True)
        finally:
            logf.close()
        deadline = time.time() + 25
        ver = None
        while time.time() < deadline:
            if p.poll() is not None:
                last_err = f"chromium exited rc={p.returncode}"
                break
            try:
                v = http_json(f"http://127.0.0.1:{port}/json/version")
                if v:
                    if port_owned_by(p.pid, port):
                        ver = v
                        break
                    # Port responded but is owned by a different process: bind race.
                    last_err = f"port {port} answered but is not owned by pid {p.pid}"
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if ver and p.poll() is None and port_owned_by(p.pid, port):
            break
        if ver is None and last_err is None:
            last_err = f"CDP did not come up on port {port}"
        # Failed attempt: clean up our own process and retry another port.
        try:
            if p is not None and p.poll() is None:
                try:
                    os.killpg(os.getpgid(p.pid), 15)
                except Exception:
                    p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:
                    try:
                        os.killpg(os.getpgid(p.pid), 9)
                    except Exception:
                        pass
        except Exception:
            pass
        ver = None
        p = None
    if not ver or p is None:
        raise HilError("launch_failed",
                       f"CDP did not come up after retries: {last_err}; see {LOGS}/{name}.log")
    if url and url != "about:blank":
        if ext_dir:
            time.sleep(1.5)  # let declarativeNetRequest static rules load
        try:
            c = connect(port)
            try:
                c.call("Page.navigate", {"url": url})
            finally:
                c.close()
        except Exception as e:
            log(f"initial navigation failed: {e}")
    state_url = redact_url(url)
    resume = recovery_url(url)
    st[name] = {"pid": p.pid, "port": port, "profile_dir": prof,
                "started_at": int(time.time()), "url": state_url,
                "resume_url": resume,
                "proxy": proxy, "no_proxy": no_proxy,
                "config": (os.path.abspath(args.config) if getattr(args, "config", None) else None),
                "scope": (os.path.abspath(scope_arg) if scope_arg else None),
                "ext": ext_dir}
    save_state(st)
    return {"profile": name, "pid": p.pid, "cdp_port": port,
            "cdp": f"http://127.0.0.1:{port}",
            "browser": ver.get("Browser"), "proxy": proxy,
            "header_ext": bool(ext_dir), "url": state_url}


def cmd_start(args):
    with state_lock():
        info = _start_locked(args)
    if getattr(args, "quiet", False):
        return
    print(json.dumps(info, indent=1))


def _recover_profile(name, s):
    """Relaunch a profile whose browser process died (preserving config/proxy/scope)."""
    validate_profile(name)
    with state_lock():
        st = load_state()
        cur = st.get(name) or s or {}
        status = entry_status(name, cur)
        if status == "ok":
            try:
                http_json(f"http://127.0.0.1:{cur['port']}/json/version")
                return cur
            except Exception:
                pass
        if entry_alive(name, cur):
            _kill_entry_if_owned(name, cur)
            time.sleep(0.2)
        resume = cur.get("resume_url") or recovery_url(cur.get("url") or "about:blank")
        print(json.dumps({"hil": "recovering closed profile", "profile": name,
                          "url": redact_url(resume)}), file=sys.stderr)
        ns = argparse.Namespace(
            profile=name, port=None, url_opt=resume, url_pos=None,
            config=cur.get("config"), proxy=cur.get("proxy"),
            no_proxy=bool(cur.get("no_proxy")), no_sandbox=False, quiet=True,
            scope=cur.get("scope"))
        _start_locked(ns)
        return load_state()[name]


def profile_state(args):
    name = getattr(args, "profile", None)
    validate_profile(name)
    st = load_state()
    if name not in st:
        raise HilError("profile_not_started",
                       f"profile '{name}' not started (run: start --profile {name})")
    s = st[name]
    status = entry_status(name, s)
    if status == "ok":
        try:
            http_json(f"http://127.0.0.1:{s['port']}/json/version")
            return s
        except Exception:
            pass
        return _recover_profile(name, s)
    return _recover_profile(name, s)


# ----------------------------- frames/targets ------------------------------

def _frame_tree(c):
    res = c.call("Page.getFrameTree")
    tree = res.get("frameTree") or {}
    out = []

    def walk(node):
        f = node.get("frame") or {}
        out.append({"id": f.get("id"), "url": f.get("url"), "parentId": f.get("parentId")})
        for ch in node.get("childFrames") or []:
            walk(ch)
    walk(tree)
    return out


def _eval_in_frame(c, expr, frame=None):
    if not frame or frame == "main":
        return c.eval(expr)
    frames = _frame_tree(c)
    if not frames:
        raise HilError("frame_not_found", "no frames available")
    main = frames[0]
    if frame == "all":
        results = []
        for f in frames:
            is_main = (f["id"] == main["id"] and f.get("parentId") is None)
            val = None
            try:
                if is_main:
                    val = c.eval(expr)
                else:
                    w = c.call("Page.createIsolatedWorld", {
                        "frameId": f["id"], "worldName": "hil", "grantUniveralAccess": False})
                    val = c.eval(expr, context_id=w.get("executionContextId"))
            except CDPEvalError as e:
                val = {"error": e.detail}
            except CDPError:
                if is_main:
                    raise
                val = {"error": "frame evaluation failed"}
            results.append({"frameId": f["id"], "url": redact_url(f.get("url")), "value": val})
        return results
    matches = [f for f in frames if frame in (f.get("url") or "")]
    if not matches:
        raise HilError("frame_not_found", f"no frame with url containing {frame!r}")
    f = matches[0]
    if f["id"] == main["id"] and f.get("parentId") is None:
        return c.eval(expr)
    w = c.call("Page.createIsolatedWorld", {
        "frameId": f["id"], "worldName": "hil", "grantUniveralAccess": False})
    return c.eval(expr, context_id=w.get("executionContextId"))


# ----------------------------- rate limiting -------------------------------

def rate_limit_check(args, url):
    try:
        limit = int(getattr(args, "max_per_minute", 0) or 0)
    except Exception:
        limit = 0
    if limit <= 0:
        try:
            cfg = load_config(getattr(args, "config", None))
            limit = int(cfg.get("max_per_minute") or 0)
        except Exception:
            limit = 0
    if limit <= 0:
        return
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except Exception:
        host = ""
    now = time.time()
    with state_lock():
        data = {}
        try:
            if os.path.exists(RATE_FILE):
                with open(RATE_FILE) as f:
                    data = json.load(f)
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        for h in list(data.keys()):
            data[h] = [t for t in data[h] if isinstance(t, (int, float)) and now - t < 60]
            if not data[h]:
                data.pop(h, None)
        times = data.get(host, [])
        if len(times) >= limit:
            wait = max(0.0, 60 - (now - min(times)))
            raise HilError("rate_limited",
                           f"max {limit}/minute exceeded for host {host}; retry in {wait:.1f}s",
                           {"host": host, "limit": limit, "retry_after": round(wait, 1)})
        times.append(now)
        data[host] = times
        secure_write_json(RATE_FILE, data, 0o600, indent=1)


# ----------------------------- commands ------------------------------------

def cmd_status(args):
    st = load_state()
    out = {"profiles": {}}
    for name, s in st.items():
        try:
            validate_profile(name)
        except HilError:
            continue
        is_alive = entry_alive(name, s)
        if is_alive and entry_status(name, s) == "ok":
            try:
                pages = get_targets(s["port"])
                cur = [{"url": redact_url(p.get("url")), "title": p.get("title")}
                       for p in pages if p.get("type") == "page"][:5]
            except Exception as e:
                cur = [{"error": str(e)}]
        else:
            cur = []
        out["profiles"][name] = {"pid": s.get("pid"), "alive": is_alive,
                                 "cdp": f"http://127.0.0.1:{s['port']}", "pages": cur}
    print(json.dumps(out, indent=1))


def cmd_snap(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        data = c.eval("""(() => ({url: location.href, title: document.title,
            ready: document.readyState,
            text: (document.body && document.body.innerText || '').slice(0, %d)}))()""" % int(args.chars))
    finally:
        c.close()
    if isinstance(data, dict) and isinstance(data.get("url"), str):
        data["url"] = redact_url(data["url"])
    print(json.dumps(data, indent=1))


def cmd_html(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        sel = args.selector
        expr = ("document.querySelector(%s).outerHTML" % json.dumps(sel)) if sel \
            else "document.documentElement.outerHTML"
        val = c.eval(expr)
    finally:
        c.close()
    print(val[: args.chars] if isinstance(val, str) else json.dumps(val))


def _all_cookies(c, url=None):
    if url:
        res = c.call("Network.getCookies", {"urls": [url]})
        return res.get("cookies", [])
    try:
        res = c.call("Storage.getCookies")
    except CDPError:
        res = c.call("Network.getAllCookies")
    return res.get("cookies", [])


def cmd_cookies(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        url = args.url or c.eval("location.href")
        cookies = _all_cookies(c, args.url)
        full = []
        for ck in cookies:
            full.append({"name": ck.get("name"), "value": ck.get("value"),
                         "domain": ck.get("domain"), "path": ck.get("path"),
                         "httpOnly": ck.get("httpOnly"), "secure": ck.get("secure"),
                         "sameSite": ck.get("sameSite"),
                         "expires": ck.get("expires")})
    finally:
        c.close()
    os.makedirs(ARTIFACTS, exist_ok=True)
    _secure_chmod(ARTIFACTS, 0o700)
    outp = os.path.join(ARTIFACTS, f"cookies-{args.profile}.json")
    try:
        secure_write_json(outp, full, 0o600, indent=1)
        saved = outp
    except Exception as e:
        saved = f"save failed: {e}"
    view = full if args.full else [
        {**{k: v for k, v in ck.items() if k != "value"},
         "value": (ck["value"][:6] + "…") if ck.get("value") else ""} for ck in full]
    print(json.dumps({"url": redact_url(url), "count": len(full), "saved": saved,
                      "cookies": view}, indent=1))


def cmd_storage(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        val = c.eval("""(() => {
          const dump = s => { const o={}; for (let i=0;i<s.length;i++){const k=s.key(i); o[k]=s.getItem(k);} return o; };
          return {origin: location.origin, localStorage: dump(localStorage), sessionStorage: dump(sessionStorage)};
        })()""")
    finally:
        c.close()
    print(json.dumps(fit_json(val, args.chars), indent=1))


def cmd_eval(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        val = _eval_in_frame(c, args.js, getattr(args, "frame", None))
    finally:
        c.close()
    out = fit_json({"result": val}, args.chars)
    print(json.dumps(out, indent=1))


def _element_center_js(selector, text, idx=0):
    return r"""(function(cfg){
      var el=null;
      if (cfg.selector) { el=document.querySelector(cfg.selector); }
      else if (cfg.text !== null) {
        var all=[].slice.call(document.querySelectorAll('button,a,input,label,[role="button"],summary,[onclick]'));
        var exact=all.filter(function(e){var t=(e.innerText||e.value||e.getAttribute('aria-label')||'').trim();return t===cfg.text;});
        var part=all.filter(function(e){var t=(e.innerText||e.value||e.getAttribute('aria-label')||'').trim();return t.indexOf(cfg.text)>=0;});
        el=exact[cfg.idx]||part[cfg.idx]||null;
      }
      if (!el) return {found:false};
      try{ el.scrollIntoView({block:'center',inline:'center',behavior:'instant'}); }catch(e){}
      return new Promise(function(resolve){
        requestAnimationFrame(function(){ requestAnimationFrame(function(){
          var r=el.getBoundingClientRect();
          if (!r.width || !r.height) { resolve({found:false, reason:'zero_size', tag:el.tagName}); return; }
          var x=r.left+r.width/2, y=r.top+r.height/2;
          var top=null, covered=false, cb=null;
          try{
            top=document.elementFromPoint(x,y);
            if (top && top!==el && !el.contains(top) && !top.contains(el)) {
              covered=true;
              cb={tag:top.tagName, id:top.id||'', cls:(top.className||'').toString().slice(0,120),
                  text:(top.innerText||top.getAttribute('aria-label')||'').trim().slice(0,100)};
            }
          }catch(e){}
          resolve({found:true, x:x, y:y, w:r.width, h:r.height,
                   tag:el.tagName, id:el.id||'', disabled:!!el.disabled,
                   covered:covered, covered_by:cb,
                   text:(el.innerText||el.value||el.getAttribute('aria-label')||'').trim().slice(0,120)});
        }); });
      });
    })(__CFG__)"""


def cmd_click(args):
    """Trusted mouse click via CDP Input (mouseMoved/mousePressed/mouseReleased)."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        if args.x is not None and args.y is not None:
            info = {"found": True, "x": float(args.x), "y": float(args.y)}
        else:
            if not args.selector and args.text is None:
                raise HilError("invalid_click", "provide --selector, --text, or --x/--y")
            cfg = {"selector": args.selector, "text": args.text, "idx": args.idx}
            info = c.eval(_element_center_js(args.selector, args.text, args.idx).replace("__CFG__", json.dumps(cfg)))
        if not isinstance(info, dict) or not info.get("found"):
            raise HilError("element_not_found", f"click target not found: {info!r}")
        if info.get("covered") and not getattr(args, "force", False):
            raise HilError("element_covered",
                           f"click point is covered by {info.get('covered_by')}; "
                           "dismiss the overlay or pass --force",
                           {"target": info.get("text"), "covered_by": info.get("covered_by")})
        x, y = float(info["x"]), float(info["y"])
        button = "right" if getattr(args, "right", False) else "left"
        c.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        c.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y,
                                           "button": button, "buttons": 2 if button == "right" else 1,
                                           "clickCount": 1})
        c.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y,
                                           "button": button, "buttons": 0, "clickCount": 1})
        time.sleep(0.15)
        after = None
        try:
            after = {"url": redact_url(c.eval("location.href")), "title": c.eval("document.title")}
        except Exception:
            pass
        out = {"clicked": True, "target": info, "url": (after or {}).get("url")}
        if after and after.get("title") is not None:
            out["title"] = after["title"]
        # Never return secret input values; only geometry/tag metadata.
        print(json.dumps(out, indent=1))
    finally:
        c.close()


def cmd_type(args):
    """Trusted text entry via CDP Input.insertText (optional focus selector/Enter)."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        if args.selector:
            js = r"""(function(cfg){
              var el=document.querySelector(cfg.sel);
              if(!el) return {found:false};
              try{ el.scrollIntoView({block:'center',behavior:'instant'}); el.focus(); }catch(e){}
              if (cfg.clear) { try{ el.select(); }catch(e){} }
              else { try{ if (el.setSelectionRange && typeof el.value==='string') el.setSelectionRange(el.value.length, el.value.length); }catch(e){} }
              return {found:true, tag:el.tagName, id:el.id||'', disabled:!!el.disabled};
            })(__CFG__)"""
            info = c.eval(js.replace("__CFG__", json.dumps({"sel": args.selector, "clear": bool(args.clear)})))
            if not isinstance(info, dict) or not info.get("found"):
                raise HilError("element_not_found", f"type target not found: {args.selector}")
        if args.text:
            c.call("Input.insertText", {"text": args.text})
        if args.submit:
            for p in (
                {"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13},
                {"type": "char", "text": "\r", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13},
                {"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13},
            ):
                c.call("Input.dispatchKeyEvent", p)
        time.sleep(0.15)
        val_len = None
        if args.selector:
            try:
                v = c.eval("(function(){var e=document.querySelector(%s);return e && typeof e.value==='string'?e.value.length:null;})()" % json.dumps(args.selector))
                val_len = v if isinstance(v, int) else None
            except Exception:
                pass
        out = {"typed": len(args.text or ""), "submitted": bool(args.submit),
               "selector": args.selector, "value_len": val_len}
        print(json.dumps(out, indent=1))
    finally:
        c.close()


def cmd_reload(args):
    """Reload the current page (fresh captcha/session state) and wait for ready."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        c.call("Page.reload", {"ignoreCache": bool(getattr(args, "ignore_cache", False))})
        deadline = time.time() + (getattr(args, "timeout", None) or 15)
        url = None; ready = None
        while time.time() < deadline:
            try:
                url = c.eval("location.href")
                ready = c.eval("document.readyState")
                if ready == "complete":
                    break
            except Exception:
                pass
            time.sleep(0.25)
        print(json.dumps({"reloaded": True, "url": redact_url(url),
                          "readyState": ready}, indent=1))
    finally:
        c.close()


def _xdotool_focus(pid):
    """Raise the Chromium window for a profile on the current X display."""
    if not shutil.which("xdotool") or not os.environ.get("DISPLAY"):
        return {"raised": False, "reason": "xdotool_or_display_unavailable"}
    try:
        out = subprocess.check_output(
            ["xdotool", "search", "--onlyvisible", "--pid", str(int(pid))],
            text=True, timeout=3, stderr=subprocess.DEVNULL)
        wids = [w.strip() for w in out.split() if w.strip()]
        attempted = False
        for wid in wids:
            # Don't use --sync: on WSLg windowactivate can block indefinitely even
            # though the raise succeeded. Issue both best-effort commands.
            for cmd in (["xdotool", "windowraise", wid],
                        ["xdotool", "windowactivate", wid]):
                try:
                    subprocess.run(cmd, timeout=1.5, check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    attempted = True
                except Exception:
                    pass
        return {"raised": attempted, "window_ids": wids}
    except Exception as e:
        return {"raised": False, "error": str(e)}


def cmd_focus(args):
    """Bring the profile's Chromium window and page tab to the front."""
    s = profile_state(args)
    raised = _xdotool_focus(s.get("pid"))
    tab = None
    try:
        c = connect_args(args, s["port"])
        try:
            c.call("Page.bringToFront")
            tab = {"url": redact_url(c.eval("location.href")), "title": c.eval("document.title")}
        finally:
            c.close()
    except Exception as e:
        tab = {"error": str(e)}
    print(json.dumps({"profile": args.profile, "window": raised, "page": tab}, indent=1))


CAPTCHA_STATUS_JS = r"""(function(){
  var frames=[].slice.call(document.querySelectorAll('iframe')).map(function(f){
    var r=f.getBoundingClientRect(), s=getComputedStyle(f);
    return {src:(f.src||'').slice(0,240), w:Math.round(r.width), h:Math.round(r.height),
            display:s.display, visibility:s.visibility, opacity:s.opacity,
            onscreen: (r.width>0 && r.height>0 && s.display!=='none' && s.visibility!=='hidden' && r.top>=0 && r.bottom<=window.innerHeight)};
  }).filter(function(x){return /hcaptcha|recaptcha/i.test(x.src);});
  var resp=null;
  try{
    var ta=document.querySelector('textarea[name="h-captcha-response"], textarea[name="g-recaptcha-response"]');
    if(ta) resp=(ta.value||'').length;
  }catch(e){}
  return {url:location.href, title:document.title, hcaptcha_loaded: !!(window.hcaptcha && window.hcaptcha.render),
          response_len:resp, frames:frames};
})()"""


def _iframe_captcha_state(ws_url):
    try:
        c = CDP(ws_url)
        try:
            body = c.eval("document.body ? document.body.innerText.slice(0,600) : ''")
            href = c.eval("location.href")
        finally:
            c.close()
        text = (body or "").strip()
        low = text.lower()
        if "please try again" in low or "try again" in low:
            state = "error"
        elif "verify" in low or "challenge" in low:
            state = "challenge"
        else:
            state = "loaded"
        return {"state": state, "text": text[:200], "url": redact_url(href or "")}
    except Exception as e:
        return {"state": "unreachable", "error": str(e)}


def cmd_captcha_status(args):
    """Inspect hCaptcha frames/challenge health on the profile page."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        page = c.eval(CAPTCHA_STATUS_JS)
    finally:
        c.close()
    frames = (page or {}).get("frames") or []
    def _kind(u):
        u = u or ""
        if "frame=challenge" in u:
            return "challenge"
        if "frame=checkbox" in u:
            return "checkbox"
        return "other"
    def _is_active(kind):
        # Only a visible/onscreen challenge counts. hCaptcha leaves a hidden
        # challenge frame in the DOM after a silent pass; its error template
        # is not an active failure.
        for f in frames:
            if _kind(f.get("src")) == kind:
                if f.get("onscreen") and f.get("display") != "none" and f.get("visibility") != "hidden":
                    return True
        return False
    frame_checks = []
    try:
        targets = get_targets(s["port"])
    except Exception:
        targets = []
    for t in targets:
        if t.get("type") == "iframe" and "hcaptcha" in (t.get("url") or ""):
            kind = _kind(t.get("url"))
            st = _iframe_captcha_state(t.get("webSocketDebuggerUrl"))
            st["src"] = redact_url((t.get("url") or "")[:240])
            st["frame_kind"] = kind
            st["active"] = _is_active(kind)
            if st.get("state") == "error" and not st["active"]:
                st["state"] = "inactive_error"
            frame_checks.append(st)
    error = any(f.get("state") == "error" and f.get("active") for f in frame_checks)
    challenge = any(f.get("state") == "challenge" and f.get("active") for f in frame_checks)
    widget_present = any("frame=checkbox" in f.get("src", "") for f in frames)
    onscreen = any(f.get("onscreen") for f in frames)
    healthy = widget_present and not error
    out = {"url": redact_url((page or {}).get("url")),
           "hcaptcha_loaded": bool((page or {}).get("hcaptcha_loaded")),
           "widget_present": widget_present,
           "widget_visible": onscreen,
           "response_len": (page or {}).get("response_len"),
           "frames": frame_checks or frames,
           "state": "error" if error else ("challenge" if challenge else ("ok" if healthy else "absent")),
           "healthy": healthy}
    if error:
        out["hint"] = ("hCaptcha challenge is actively showing an error; reload the page "
                       "(hil_browser.py reload --profile <P>) and retry with trusted click/type.")
    print(json.dumps(out, indent=1))


def cmd_shot(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        r = c.call("Page.captureScreenshot", {"format": "png"})
    finally:
        c.close()
    path = args.path or os.path.join(HERE, f"shot-{args.profile}-{int(time.time())}.png")
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "wb") as f:
        f.write(base64.b64decode(r["data"]))
    _secure_chmod(path, 0o600)
    print(json.dumps({"path": os.path.abspath(path), "bytes": os.path.getsize(path)}, indent=1))


def cmd_targets(args):
    s = profile_state(args)
    pages = []
    for t in get_targets(s["port"]):
        if t.get("type") != "page" or (t.get("url") or "").startswith("devtools://"):
            continue
        pages.append({"id": t.get("id"), "url": redact_url(t.get("url") or ""),
                      "title": t.get("title") or ""})
    print(json.dumps({"targets": pages}, indent=1))


def cmd_open(args):
    st = load_state()
    enforce_scope(args, args.url, state_entry=st.get(args.profile))
    s = profile_state(args)
    if getattr(args, "new_tab", False):
        b = connect(s["port"], want_browser=True)
        try:
            res = b.call("Target.createTarget", {"url": "about:blank"})
            tid = res.get("targetId")
        finally:
            b.close()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                if any(t.get("id") == tid for t in get_targets(s["port"])):
                    break
            except Exception:
                pass
            time.sleep(0.1)
        c = connect(s["port"], target=tid)
        try:
            c.call("Page.navigate", {"url": args.url})
        finally:
            c.close()
        print(json.dumps({"navigated": args.url, "new_tab": True, "targetId": tid}, indent=1))
        return
    c = connect_args(args, s["port"])
    try:
        c.call("Page.navigate", {"url": args.url})
    finally:
        c.close()
    print(json.dumps({"navigated": args.url}, indent=1))


def cmd_waitfor(args):
    s = profile_state(args)
    c = connect_args(args, s["port"])
    needle = args.needle
    is_selector = needle.startswith(('.', '#', '['))
    js = """(() => { const n=%s;
      if (%s) return !!document.querySelector(n);
      return (document.body && document.body.innerText || '').includes(n);
    })()""" % (json.dumps(needle), "true" if is_selector else "false")
    deadline = time.time() + args.timeout
    found = False
    error = None
    try:
        while time.time() < deadline:
            try:
                if _eval_in_frame(c, js, getattr(args, "frame", None)) is True:
                    found = True
                    break
            except CDPEvalError as e:
                msg = str(e.detail)
                if (is_selector or "SyntaxError" in msg or "not a valid selector" in msg
                        or "DOMException" in msg):
                    error = msg
                    break
            except CDPError as e:
                if e.error in ("cdp_closed", "cdp_timeout"):
                    raise
            time.sleep(0.5)
    finally:
        c.close()
    out = {"found": found, "needle": needle}
    if error:
        out["error"] = error
    print(json.dumps(out))
    sys.exit(0 if found else 2)


def _collect_checkpoint(c):
    state = c.eval("""(() => ({url: location.href, title: document.title,
        ready: document.readyState,
        text: (document.body && document.body.innerText || '').slice(0, 20000)}))()""")
    cookies = {"cookies": _all_cookies(c)}
    storage = c.eval("""(() => {
      const dump = s => { const o={}; for (let i=0;i<s.length;i++){const k=s.key(i); o[k]=s.getItem(k);} return o; };
      return {origin: location.origin, localStorage: dump(localStorage), sessionStorage: dump(sessionStorage)};
    })()""")
    shot = c.call("Page.captureScreenshot", {"format": "png"})
    return state, cookies, storage, shot


def _write_checkpoint(outdir, state, cookies, storage, shot):
    os.makedirs(outdir, exist_ok=True)
    _secure_chmod(outdir, 0o700)
    secure_write_json(os.path.join(outdir, "state.json"), state, 0o600, indent=1)
    secure_write_json(os.path.join(outdir, "cookies.json"), cookies, 0o600, indent=1)
    secure_write_json(os.path.join(outdir, "storage.json"), storage, 0o600, indent=1)
    atomic_write_bytes(os.path.join(outdir, "screen.png"),
                       base64.b64decode(shot["data"]), 0o600)


def cmd_checkpoint(args):
    """Capture the full UI state at a human checkpoint into one folder."""
    s = profile_state(args)
    ts = time.strftime("%Y%m%d-%H%M%S")
    outdir = args.dir or os.path.join(CHECKPOINTS, f"{args.profile}-{ts}")
    c = connect_args(args, s["port"])
    try:
        state, cookies, storage, shot = _collect_checkpoint(c)
    finally:
        c.close()
    _write_checkpoint(outdir, state, cookies, storage, shot)
    url = state.get("url") if isinstance(state, dict) else None
    print(json.dumps({"checkpoint_dir": os.path.abspath(outdir),
                      "url": redact_url(url), "title": (state or {}).get("title"),
                      "cookie_count": len(cookies.get("cookies", []))}, indent=1))


CAPTURE_HOOK = r"""(() => {
  if (!window.__hilHooked) {
    window.__hilHooked = 1; window.__hilCap = [];
    const oOpen = XMLHttpRequest.prototype.open, oSet = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.open = function(m,u){ this.__u = u; return oOpen.apply(this, arguments); };
    XMLHttpRequest.prototype.setRequestHeader = function(k,v){
      if (/^authorization$/i.test(k)) { try { window.__hilCap.push({u:String(this.__u), h:String(v)}); } catch(e){} }
      return oSet.apply(this, arguments);
    };
    const of = window.fetch;
    window.fetch = function(){
      try {
        const a=arguments[0], b=arguments[1]||{}, u=(a&&a.url)||a, h=b.headers; let hv=null;
        if (h) { if (h.get) hv=h.get('authorization'); else hv=h.Authorization||h.authorization; }
        if (hv) window.__hilCap.push({u:String(u), h:String(hv)});
      } catch(e){}
      return of.apply(this, arguments);
    };
  }
  return (window.__hilCap||[]).length;
})()"""


def cmd_capture(args):
    """Hook XHR/fetch and report the app's live Authorization values (claims by default)."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        c.eval(CAPTURE_HOOK)
        if args.wait:
            time.sleep(args.wait)
        full = "true" if args.full else "false"
        js = r"""(() => {
          const c = (window.__hilCap || []).slice(-%d);
          return c.map(x => {
            const o = {url: String(x.u).slice(0,200), len: (x.h||'').length, prefix: String(x.h||'').slice(0,7)};
            try {
              const tok = String(x.h).replace(/^Bearer /,'');
              const p = JSON.parse(atob(tok.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
              o.exp = p.exp; o.aud = (p.aud||[]).length; o.user = (p.user&&p.user.id)||null; o.sid = p.sid||null;
            } catch(e) {}
            if (%s) o.header = x.h;
            return o;
          });
        })()""" % (args.limit, full)
        val = c.eval(js)
    finally:
        c.close()
    out = fit_json({"captured": len(val or []), "entries": val}, args.chars)
    print(json.dumps(out, indent=1))


def cmd_inpage(args):
    """Run a fetch from the page using the most recent captured bearer token."""
    st = load_state()
    enforce_scope(args, args.url, state_entry=st.get(args.profile))
    rate_limit_check(args, args.url)
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        c.eval(CAPTURE_HOOK)
        body = args.body
        js = r"""(async () => {
          const caps = (window.__hilCap || []).filter(x => /^Bearer /.test(x.h||''));
          if (!caps.length) return JSON.stringify({error: 'no captured token; run: capture --wait 10 (page must make an authenticated request)'});
          const t = caps[caps.length-1].h;
          const opts = {method: %s, headers: {'Authorization': t, 'Accept': 'application/json'}, credentials: 'omit'};
          %s
          const r = await fetch(%s, opts);
          const text = await r.text();
          return JSON.stringify({status: r.status, body: text.slice(0, %d)});
        })()""" % (
            json.dumps(args.method.upper()),
            ("opts.headers['Content-Type']='application/json'; opts.body=%s;" % json.dumps(body)) if body is not None else "",
            json.dumps(args.url),
            args.max_body,
        )
        val = c.eval(js)
    finally:
        c.close()
    print(val if isinstance(val, str) else json.dumps(val))


# ---------------------------- hunt helpers ---------------------------------

OVERLAY_JS = r"""(function(cfg){
  var old=document.getElementById(cfg.id); if(old) old.remove();
  var box=document.createElement('div'); box.id=cfg.id;
  if (cfg.handoffId) box.setAttribute('data-hil-handoff', cfg.handoffId);
  box.style.cssText='position:fixed;right:20px;bottom:20px;z-index:2147483647;background:#fff;color:#000;padding:16px;border:2px solid #b3261e;border-radius:10px;font:14px system-ui;box-shadow:0 8px 30px rgba(0,0,0,.35);max-width:360px';
  var h=document.createElement('div'); h.textContent=cfg.title; h.style.cssText='font-weight:700;margin-bottom:8px';
  var inp=document.createElement('input'); inp.id=cfg.id+'-input'; inp.placeholder=cfg.placeholder||'';
  if(cfg.field){ inp.name=String(cfg.field); inp.setAttribute('data-hil-field', String(cfg.field)); }
  inp.inputMode=(cfg.kind==='mfa'||cfg.kind==='captcha'||cfg.inputMode==='numeric')?'numeric':'text';
  inp.autocomplete='one-time-code';
  inp.style.cssText='font-size:19px;width:150px;padding:6px;border:1px solid #888;border-radius:6px;margin-right:8px';
  var btn=document.createElement('button'); btn.id=cfg.id+'-submit'; btn.textContent=cfg.buttonText||'Submit';
  btn.style.cssText='font-size:15px;padding:7px 12px;border-radius:6px;border:1px solid #333;background:#111;color:#fff;cursor:pointer';
  var res=document.createElement('div'); res.id=cfg.id+'-result';
  res.style.cssText='margin-top:10px;font-size:12px;white-space:pre-wrap;word-break:break-all';
  box.append(h,inp,btn,res); document.body.appendChild(box);
  window.__hilOverlayResult=null; window.__hilOverlayFilled=false; window.__hilOverlayMaskedLen=0;
  if (cfg.handoffId) {
    window.__hilHandoff={id:cfg.handoffId, submitted:false, submitting:false, acked:false,
                         filled:false, masked_len:0, result:null};
  }
  function redactText(t, v) {
    var s=String(t==null?'':t);
    if (v) s=s.split(v).join('[REDACTED]');
    return s.slice(0,2000);
  }
  async function go(){
    var v=inp.value.trim();
    window.__hilOverlayFilled=v.length>0; window.__hilOverlayMaskedLen=v.length;
    if (window.__hilHandoff){
      window.__hilHandoff.filled=v.length>0; window.__hilHandoff.masked_len=v.length;
      window.__hilHandoff.submitted=true; window.__hilHandoff.submitting=!!cfg.submitUrl;
    }
    if(!cfg.submitUrl){
      res.textContent='value captured';
      var rr={status:'acked'};
      window.__hilOverlayResult=rr;
      if (window.__hilHandoff){ window.__hilHandoff.submitting=false; window.__hilHandoff.acked=true; window.__hilHandoff.result=rr; }
      return;
    }
    res.textContent='submitting…';
    var headers={'Content-Type':'application/json','Accept':'application/json'};
    if(cfg.token) headers['Authorization']='Bearer '+cfg.token;
    (cfg.headers||[]).forEach(function(s){ var i=s.indexOf(':'); if(i>0) headers[s.slice(0,i).trim()]=s.slice(i+1).trim(); });
    var body=cfg.body?cfg.body.replace(/\{value\}/g,v):JSON.stringify({value:v});
    try{
      var r=await fetch(cfg.submitUrl,{method:cfg.method||'POST',headers:headers,body:body});
      var t=await r.text();
      var safe=redactText(t,v);
      var out={status:r.status,body:safe};
      window.__hilOverlayResult=out;
      res.textContent=r.status+' '+safe;
      if(window.__hilHandoff){ window.__hilHandoff.submitting=false; window.__hilHandoff.acked=true; window.__hilHandoff.result=out; }
    }catch(e){
      var err=redactText(String(e),v);
      var out2={error:err};
      window.__hilOverlayResult=out2; res.textContent='ERR '+err;
      if(window.__hilHandoff){ window.__hilHandoff.submitting=false; window.__hilHandoff.acked=true; window.__hilHandoff.result=out2; }
    }
  }
  inp.addEventListener('input',function(){
    window.__hilOverlayMaskedLen=inp.value.length; window.__hilOverlayFilled=inp.value.length>0;
    if(window.__hilHandoff){ window.__hilHandoff.masked_len=inp.value.length; window.__hilHandoff.filled=inp.value.length>0; }
  });
  btn.addEventListener('click',go);
  inp.addEventListener('keydown',function(e){ if(e.key==='Enter') go(); });
  if(cfg.autoValue){
    inp.value=String(cfg.autoValue);
    window.__hilOverlayMaskedLen=inp.value.length; window.__hilOverlayFilled=true;
    if(window.__hilHandoff){ window.__hilHandoff.masked_len=inp.value.length; window.__hilHandoff.filled=true; }
  }
  inp.focus();
  return 'overlay ready on '+location.href;
})(__CFG__)"""

HCAPTCHA_JS = r"""(function(cfg){
  var id='__hilHc'; var old=document.getElementById(id); if(old) old.remove();
  var d=document.createElement('div'); d.id=id;
  d.style.cssText='position:fixed;right:20px;bottom:180px;z-index:2147483647;background:#fff;padding:10px;border:2px solid #b3261e;border-radius:10px';
  d.textContent='hCaptcha loading…'; document.body.appendChild(d);
  window.__hilHcaptcha=null;
  function render(){ d.textContent=''; try{ hcaptcha.render(d,{sitekey:cfg.siteKey, callback:function(t){ window.__hilHcaptcha=t; d.style.borderColor='#0b6b46'; }}); }
    catch(e){ d.textContent='render error: '+e; } }
  if (window.hcaptcha && window.hcaptcha.render) { render(); }
  else {
    window.__hilHcOnload=render;
    var s=document.createElement('script');
    s.src='https://js.hcaptcha.com/1/api.js?onload=__hilHcOnload&render=explicit';
    s.async=true; s.defer=true;
    s.onerror=function(){ d.textContent='hCaptcha script blocked (CSP/network)'; };
    document.head.appendChild(s);
  }
  return 'hcaptcha injected at '+location.href;
})(__CFG__)"""


def _print(val):
    print(val if isinstance(val, str) else json.dumps(val, indent=1))


def _resolve_token(args):
    """Resolve an explicit token from --token / --token-file / --token-env."""
    tok = getattr(args, "token", None)
    if tok:
        return tok
    tf = getattr(args, "token_file", None)
    if tf:
        try:
            with open(tf) as f:
                return f.read().strip()
        except Exception as e:
            raise HilError("token_file_error", f"cannot read token file: {e}")
    te = getattr(args, "token_env", None)
    if te:
        v = os.environ.get(te)
        if v is None:
            raise HilError("token_env_missing", f"environment variable not set: {te}")
        return v.strip()
    return None


def _totp_now(secret, digits=6, period=30):
    """RFC 6238 TOTP (SHA1) from a base32 secret; never logged."""
    s = re.sub(r"\s+", "", secret or "").upper()
    if not s:
        raise HilError("totp_invalid", "empty TOTP secret")
    pad = (-len(s)) % 8
    try:
        key = base64.b32decode(s + "=" * pad, casefold=True)
    except Exception as e:
        raise HilError("totp_invalid", f"invalid base32 TOTP secret: {e}")
    counter = int(time.time()) // period
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0f
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7fffffff) % (10 ** digits)
    return str(code).zfill(digits)


def _totp_from_file(path):
    try:
        with open(path) as f:
            secret = f.read().strip()
    except Exception as e:
        raise HilError("totp_invalid", f"cannot read TOTP secret file: {e}")
    return _totp_now(secret)


OVERLAY_CHECK_JS = r"""(function(cfg){
  var el=document.getElementById(cfg.id);
  var inp=document.getElementById(cfg.id+'-input');
  var filled=!!window.__hilOverlayFilled;
  var masked=window.__hilOverlayMaskedLen||0;
  if(inp && inp.value && !filled){ filled=true; masked=inp.value.length; }
  var h=window.__hilHandoff||null;
  if(h && !filled && h.filled){ filled=true; masked=h.masked_len||masked; }
  if(h && !filled && h.masked_len){ filled=true; masked=h.masked_len; }
  var res=window.__hilOverlayResult||null;
  if(h && h.result && !res) res=h.result;
  if (res && typeof res==='object') {
    var safe={};
    Object.keys(res).forEach(function(k){ safe[k]= (typeof res[k]==='string') ? res[k].slice(0,2000) : res[k]; });
    res=safe;
  }
  return {present:!!el, filled:filled, masked_len:masked, result:res, url:location.href};
})(__CFG__)"""


def cmd_overlay(args):
    """In-page human input box: OTP/code entry or arbitrary value, optional auto-submit.

    --check never returns the typed value (only presence/filled/masked length/redacted result).
    """
    if getattr(args, "submit_url", None):
        st = load_state()
        enforce_scope(args, args.submit_url, state_entry=st.get(args.profile))
    s = profile_state(args)
    c = connect_args(args, s["port"])
    frame = getattr(args, "frame", None)
    try:
        if args.remove:
            js = r"""(function(cfg){var el=document.getElementById(cfg.id); if(el) el.remove();
                window.__hilOverlayResult=null; window.__hilOverlayFilled=false;
                window.__hilOverlayMaskedLen=0;
                if(window.__hilHandoff && cfg.handoffId && window.__hilHandoff.id===cfg.handoffId) window.__hilHandoff=null;
                return {removed:!!el};})(__CFG__)""".replace(
                "__CFG__", json.dumps({"id": args.id, "handoffId": None}))
            out = _eval_in_frame(c, js, frame)
        elif args.check:
            js = OVERLAY_CHECK_JS.replace("__CFG__", json.dumps({"id": args.id}))
            out = _eval_in_frame(c, js, frame)
            if isinstance(out, dict):
                # Strictly whitelist non-secret fields.
                out = {"present": bool(out.get("present")),
                       "filled": bool(out.get("filled")),
                       "masked_len": int(out.get("masked_len") or 0),
                       "result": out.get("result"),
                       "url": redact_url(out.get("url"))}
        else:
            token = _resolve_token(args)
            cfg = {"id": args.id, "title": args.title, "placeholder": args.placeholder,
                   "submitUrl": args.submit_url, "method": args.method.upper(),
                   "body": args.body, "token": token, "headers": args.header or []}
            if getattr(args, "totp_secret_file", None):
                cfg["autoValue"] = _totp_from_file(args.totp_secret_file)
                cfg["inputMode"] = "numeric"
                cfg["placeholder"] = cfg.get("placeholder") or "TOTP"
            js = OVERLAY_JS.replace("__CFG__", json.dumps(cfg))
            out = _eval_in_frame(c, js, frame)
        _print(out)
    finally:
        c.close()


def cmd_hcaptcha(args):
    """Inject an hCaptcha widget on the current page and wait for the solved token."""
    s = profile_state(args)
    c = connect_args(args, s["port"])
    try:
        c.eval(HCAPTCHA_JS.replace("__CFG__", json.dumps({"siteKey": args.site_key})))
        deadline = time.time() + args.timeout
        while time.time() < deadline:
            tok = c.eval("window.__hilHcaptcha||null")
            if tok:
                _print({"token": tok, "chars": len(tok), "url": c.eval("location.href")})
                return
            time.sleep(1)
        try:
            diag = c.eval("(function(){var d=document.getElementById('__hilHc');return d?d.textContent:'';})()")
        except Exception:
            diag = ""
        _print({"error": "timeout waiting for hCaptcha token",
                "widget": diag,
                "hint": "bring the HIL window to front (focus --profile <P>), solve the widget, then rerun"})
    finally:
        c.close()


def cmd_fetchas(args):
    """Page-context fetch with an explicit Bearer (pending token, second account, etc.)."""
    st = load_state()
    enforce_scope(args, args.url, state_entry=st.get(args.profile))
    s = profile_state(args)
    token = _resolve_token(args)
    c = connect_args(args, s["port"])
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    for h in (args.header or []):
        if ":" in h:
            k, v = h.split(":", 1); headers[k.strip()] = v.strip()
    if args.body is not None and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/json"
    js = r"""(async () => {
      const opts = {method: %s, headers: %s, credentials: 'omit'};
      %s
      try {
        const r = await fetch(%s, opts);
        const t = await r.text();
        return JSON.stringify({status:r.status, ctype:r.headers.get('content-type'), body:t.slice(0,%d)});
      } catch(e) { return JSON.stringify({error:String(e), hint:'CORS or blocked origin for this host'}); }
    })()""" % (json.dumps(args.method.upper()), json.dumps(headers),
               ("opts.body=%s;" % json.dumps(args.body)) if args.body is not None else "",
               json.dumps(args.url), args.max_body)
    try:
        last = None
        for _ in range(max(1, args.retries)):
            rate_limit_check(args, args.url)
            last = c.eval(js)
            parsed = None
            try:
                parsed = json.loads(last) if isinstance(last, str) else last
            except Exception:
                parsed = None
            if not (isinstance(parsed, dict) and parsed.get("error")):
                break
            time.sleep(0.5)
        _print(last)
    finally:
        c.close()


def cmd_ensure(args):
    """Idempotent start + readiness check. Recovers a closed/crashed browser."""
    name = validate_profile(args.profile)
    if args.url and args.url != "about:blank":
        enforce_scope(args, args.url, state_entry=load_state().get(name))
    st = load_state(); s = st.get(name)
    was_running = bool(s and entry_status(name, s) == "ok")
    if not was_running:
        start_url = args.url
        if s and start_url == "about:blank":
            start_url = s.get("resume_url") or recovery_url(s.get("url") or "about:blank")
            if start_url != "about:blank":
                enforce_scope(args, start_url, state_entry=s)
        ns = argparse.Namespace(
            profile=name, port=getattr(args, "port", None),
            url_opt=start_url, url_pos=None,
            config=getattr(args, "config", None),
            proxy=getattr(args, "proxy", None),
            no_proxy=getattr(args, "no_proxy", False),
            no_sandbox=False, quiet=True,
            scope=getattr(args, "scope", None))
        try:
            cmd_start(ns)
        except HilError as e:
            if e.error in ("out_of_scope", "scope_invalid", "paused"):
                raise
            if e.error != "already_running":
                log(f"ensure start error: {e.detail}")
        except SystemExit as e:
            log(f"ensure start error: {e}")
    st = load_state(); s = st.get(name)
    if not s:
        raise HilError("profile_not_started", "profile could not be started")
    port = s["port"]
    url = None; ready = None; err = None
    deadline = time.time() + (args.timeout or 20)
    while time.time() < deadline:
        try:
            c = connect(port)
            try:
                url = c.eval("location.href"); ready = c.eval("document.readyState")
            finally:
                c.close()
            if url and ready in ("interactive", "complete"):
                break
        except Exception as e:
            err = str(e)
        time.sleep(0.3)
    if url in (None, "about:blank") and args.url and args.url != "about:blank":
        try:
            enforce_scope(args, args.url, state_entry=s)
            c = connect(port)
            try:
                c.call("Page.navigate", {"url": args.url})
                url = args.url
            finally:
                c.close()
        except Exception as e:
            err = str(e)
    if getattr(args, "reload", False):
        try:
            c = connect(port)
            try:
                c.call("Page.reload", {"ignoreCache": False})
                deadline = time.time() + (args.timeout or 20)
                while time.time() < deadline:
                    try:
                        url = c.eval("location.href"); ready = c.eval("document.readyState")
                        if ready == "complete":
                            break
                    except Exception:
                        pass
                    time.sleep(0.25)
            finally:
                c.close()
        except Exception as e:
            err = str(e)
    _print({"profile": name, "restarted": not was_running, "pid": s.get("pid"),
            "cdp": f"http://127.0.0.1:{port}", "url": redact_url(url),
            "ready": ready, "reloaded": bool(getattr(args, "reload", False)), "error": err})


def cmd_doctor(args):
    """Health-check the harness: chrome, proxy, per-profile pid/CDP/page."""
    st = load_state()
    cfg = load_config(getattr(args, "config", None))
    chrome = cfg.get("chrome") or CHROME_DEFAULT
    out = {"chrome": chrome, "chrome_exists": os.path.exists(chrome),
           "state_entries": list(st.keys()), "profiles": {}}
    live_ports = {}
    for nm, es in st.items():
        if entry_alive(nm, es):
            live_ports[es.get("port")] = nm
    for name, s in st.items():
        status = entry_status(name, s)
        ok = status == "ok"; cdp = False; url = None; err = None
        try:
            pages = [p for p in get_targets(s["port"]) if p.get("type") == "page"]
            cdp = True
            if pages:
                url = redact_url(pages[0].get("url"))
        except Exception as e:
            err = str(e)
        healthy = ok and cdp
        reused = None
        if not ok:
            for pn, ps in st.items():
                if pn != name and ps.get("port") == s.get("port") and port_owned_by(ps.get("pid"), s.get("port")):
                    reused = pn
                    break
        out["profiles"][name] = {"pid": s.get("pid"), "alive": entry_alive(name, s),
                                 "status": status, "cdp": cdp,
                                 "url": url, "error": err, "port_reused_by": reused,
                                 "hint": None if healthy else f"ensure --profile {name} --url <url>"}
    proxy = cfg.get("proxy")
    if proxy:
        try:
            host, port = proxy.replace("http://", "").split(":")
            socket.create_connection((host, int(port)), timeout=1).close()
            out["proxy"] = {"url": proxy, "reachable": True}
        except Exception as e:
            out["proxy"] = {"url": proxy, "reachable": False, "error": str(e)}
    _print(out)


def cmd_wait(args):
    """Wait for page text, a CSS selector, or a URL substring (exit 0 found / 2 timeout)."""
    spec = args.for_spec or ""
    mode, sep, arg = spec.partition(":")
    if not sep or mode not in ("text", "selector", "url") or arg == "":
        raise HilError("invalid_wait",
                       f"--for must be text:..., selector:..., or url:... (got {spec!r})")
    s = profile_state(args)
    c = connect_args(args, s["port"])
    if mode == "selector":
        js = """(() => { const s=%s; return !!document.querySelector(s); })()""" % json.dumps(arg)
    elif mode == "url":
        js = """(() => location.href.includes(%s))()""" % json.dumps(arg)
    else:
        js = """(() => (document.body && document.body.innerText || '').includes(%s))()""" % json.dumps(arg)
    deadline = time.time() + args.timeout
    found = False
    error = None
    cur_url = None
    try:
        while time.time() < deadline:
            try:
                if _eval_in_frame(c, js, getattr(args, "frame", None)) is True:
                    found = True
                    break
            except CDPEvalError as e:
                msg = str(e.detail)
                if mode == "selector":
                    error = msg
                    break
            except CDPError as e:
                if e.error in ("cdp_closed", "cdp_timeout"):
                    raise
            time.sleep(0.25)
        try:
            cur_url = c.eval("location.href")
        except Exception:
            pass
    finally:
        c.close()
    out = {"found": found, "for": spec, "url": redact_url(cur_url)}
    if error:
        out["error"] = error
    print(json.dumps(out, indent=1))
    sys.exit(0 if found else 2)


# ---------------------------- handoff --------------------------------------

def validate_handoff_id(hid):
    if not isinstance(hid, str) or not ID_RE.match(hid) or hid in (".", ".."):
        raise HilError("invalid_handoff_id", f"invalid handoff id: {hid!r}")
    return hid


def _handoff_path(hid):
    validate_handoff_id(hid)
    return os.path.join(HANDOFFS, hid + ".json")


def _load_handoff(hid):
    p = _handoff_path(hid)
    if not os.path.exists(p):
        raise HilError("handoff_not_found", f"no such handoff: {hid}")
    try:
        with open(p) as f:
            return json.load(f)
    except Exception as e:
        raise HilError("handoff_invalid", f"cannot read handoff {hid}: {e}")


def _save_handoff(req):
    os.makedirs(HANDOFFS, exist_ok=True)
    _secure_chmod(HANDOFFS, 0o700)
    secure_write_json(_handoff_path(req["id"]), req, 0o600, indent=1)


HANDOFF_INFO_JS = r"""(() => {
  const el=document.getElementById('__hilOverlay');
  const h=window.__hilHandoff||null;
  const inp=document.getElementById('__hilOverlay-input');
  const filled = (h && h.filled) || !!(inp && inp.value);
  const masked = (h && h.masked_len) || (inp && inp.value ? inp.value.length : 0);
  return {present:!!el, handoff_id:(h && h.id)||null, filled:!!filled,
          masked_len:masked, submitted:!!(h&&h.submitted), submitting:!!(h&&h.submitting),
          acked:!!(h&&h.acked), result:(h&&h.result)||null, url:location.href};
})()"""


def _handoff_info(c, frame=None):
    info = _eval_in_frame(c, HANDOFF_INFO_JS, frame)
    if not isinstance(info, dict):
        info = {}
    return info


def _handoff_input(info, req):
    return {"filled": bool(info.get("filled")),
            "masked_len": int(info.get("masked_len") or 0),
            "kind": req.get("kind"),
            "field": req.get("field")}


def _handoff_until_met(c, req, info, frame=None):
    until = req.get("until") or "ack"
    if until.startswith("selector:"):
        sel = until[len("selector:"):]
        js = "(() => { const s=%s; return !!document.querySelector(s); })()" % json.dumps(sel)
        page_cond = _eval_in_frame(c, js, frame) is True
        return page_cond and (bool(info.get("acked") or info.get("submitted"))
                              or req.get("kind") in ("consent", "confirm", "choice")), None
    if until.startswith("url:"):
        sub = until[4:]
        js = "(() => location.href.includes(%s))()" % json.dumps(sub)
        page_cond = _eval_in_frame(c, js, frame) is True
        return page_cond and (bool(info.get("acked") or info.get("submitted"))
                              or req.get("kind") in ("consent", "confirm", "choice")), None
    # ack (default): submitted + (if a submit-url was used) fetch completed
    return bool(info.get("acked")), None


def _handoff_inject(c, req, frame=None):
    cfg = {"id": "__hilOverlay", "title": req.get("prompt") or req.get("kind") or "Action required",
           "placeholder": req.get("field") or req.get("kind") or "",
           "submitUrl": req.get("submit_url"), "method": (req.get("method") or "POST").upper(),
           "body": req.get("body"), "token": req.get("token"),
           "headers": req.get("headers") or [], "kind": req.get("kind"),
           "field": req.get("field"), "handoffId": req.get("id")}
    js = OVERLAY_JS.replace("__CFG__", json.dumps(cfg))
    return _eval_in_frame(c, js, frame)


def _handoff_reattach_scope(args, profile, req):
    st = load_state()
    if req.get("submit_url"):
        enforce_scope(args, req["submit_url"], state_entry=st.get(profile))


def _handoff_wait(profile, req, wait_s, args):
    s = profile_state(argparse.Namespace(profile=profile, scope=getattr(args, "scope", None),
                                         config=getattr(args, "config", None)))
    c = connect_args(args, s["port"])
    frame = req.get("frame")
    try:
        info = _handoff_info(c, frame)
        if info.get("handoff_id") != req["id"] or not info.get("present"):
            if req.get("status") != "resumed":
                _handoff_inject(c, req, frame)
                info = _handoff_info(c, frame)
        met, _ = _handoff_until_met(c, req, info, frame)
        if met:
            req["status"] = "resumed"
            req["resumed_at"] = time.time()
            req["input"] = _handoff_input(info, req)
            req["url"] = redact_url(info.get("url"))
            _save_handoff(req)
            return {"id": req["id"], "status": "resumed",
                    "input": _handoff_input(info, req), "url": redact_url(info.get("url"))}, 0
        deadline = time.time() + max(0.0, float(wait_s))
        while time.time() < deadline:
            time.sleep(0.4)
            info = _handoff_info(c, frame)
            # Guard: a human navigation may have removed the overlay; re-inject while pending.
            if (info.get("handoff_id") != req["id"] or not info.get("present")) \
                    and not info.get("acked"):
                try:
                    _handoff_inject(c, req, frame)
                    info = _handoff_info(c, frame)
                except CDPEvalError:
                    pass
            met, _ = _handoff_until_met(c, req, info, frame)
            if met:
                req["status"] = "resumed"
                req["resumed_at"] = time.time()
                req["input"] = _handoff_input(info, req)
                req["url"] = redact_url(info.get("url"))
                _save_handoff(req)
                return {"id": req["id"], "status": "resumed",
                        "input": _handoff_input(info, req),
                        "url": redact_url(info.get("url"))}, 0
        req["input"] = _handoff_input(info, req)
        req["last_url"] = redact_url(info.get("url"))
        _save_handoff(req)
        return {"id": req["id"], "status": "timeout",
                "input": _handoff_input(info, req),
                "url": redact_url(info.get("url"))}, 0
    finally:
        c.close()


def cmd_handoff(args):
    """Blocking human handoff: inject prompt, wait for human action/continue condition.

    Resumable/idempotent by --id. Typed input is never returned or persisted.
    """
    hid = args.id
    if args.status or args.cancel:
        if not hid:
            raise HilError("missing_handoff_id", "--status/--cancel require --id")
        req = _load_handoff(hid)
        profile = args.profile or req.get("profile") or "default"
        if args.cancel:
            url = req.get("url") or req.get("last_url")
            try:
                st = load_state()
                s = st.get(profile)
                if s and entry_status(profile, s) == "ok":
                    c = connect(s["port"], idx=getattr(args, "idx", 0),
                                match=getattr(args, "match", None),
                                target=getattr(args, "target", None))
                    try:
                        frame = req.get("frame")
                        _eval_in_frame(c, """(() => {
                          const el=document.getElementById('__hilOverlay'); if(el) el.remove();
                          if(window.__hilHandoff && window.__hilHandoff.id===%s) window.__hilHandoff=null;
                          window.__hilOverlayResult=null; window.__hilOverlayFilled=false; window.__hilOverlayMaskedLen=0;
                          return true; })()""" % json.dumps(hid), frame)
                        u = c.eval("location.href")
                        if u:
                            url = u
                    finally:
                        c.close()
            except Exception:
                pass
            req["status"] = "cancelled"
            req["cancelled_at"] = time.time()
            _save_handoff(req)
            inp = req.get("input") or {"filled": False, "masked_len": 0,
                                       "kind": req.get("kind"), "field": req.get("field")}
            print(json.dumps({"id": hid, "status": "cancelled", "input": inp,
                              "url": redact_url(url)}, indent=1))
            return
        # --status
        url = req.get("url") or req.get("last_url")
        inp = req.get("input") or {"filled": False, "masked_len": 0,
                                   "kind": req.get("kind"), "field": req.get("field")}
        status = req.get("status") if req.get("status") in ("resumed", "cancelled") else "pending"
        try:
            st = load_state()
            s = st.get(profile)
            if s and entry_status(profile, s) == "ok":
                c = connect(s["port"], idx=getattr(args, "idx", 0),
                            match=getattr(args, "match", None),
                            target=getattr(args, "target", None))
                try:
                    info = _handoff_info(c, req.get("frame"))
                    inp = _handoff_input(info, req)
                    if info.get("url"):
                        url = info.get("url")
                    met, _ = _handoff_until_met(c, req, info, req.get("frame"))
                    if met and status == "pending":
                        status = "resumed"
                        req["status"] = "resumed"
                        req["resumed_at"] = time.time()
                        req["input"] = inp
                        _save_handoff(req)
                finally:
                    c.close()
        except Exception:
            pass
        print(json.dumps({"id": hid, "status": status, "input": inp,
                          "url": redact_url(url)}, indent=1))
        return

    existing = None
    if hid and os.path.exists(_handoff_path(hid)):
        existing = _load_handoff(hid)

    if existing is not None:
        # Re-attach / resume wait on an existing handoff.
        req = existing
        profile = args.profile or req.get("profile") or "default"
        _handoff_reattach_scope(args, profile, req)
        if req.get("status") == "cancelled":
            print(json.dumps({"id": req["id"], "status": "cancelled",
                              "input": req.get("input") or {}, "url": redact_url(req.get("url"))}, indent=1))
            return
        if req.get("status") == "resumed":
            print(json.dumps({"id": req["id"], "status": "resumed",
                              "input": req.get("input") or {},
                              "url": redact_url(req.get("last_url") or req.get("url"))}, indent=1))
            return
        wait_s = args.wait if args.wait is not None else (
            args.timeout if args.timeout is not None else 50.0)
        wait_s = max(0.0, float(wait_s))
        if args.profile and req.get("profile") != args.profile:
            req["profile"] = args.profile
            _save_handoff(req)
        out, code = _handoff_wait(profile, req, wait_s, args)
        print(json.dumps(out, indent=1))
        return

    # New handoff request.
    profile = validate_profile(args.profile or "default")
    if args.kind not in ("mfa", "captcha", "consent", "choice", "confirm"):
        raise HilError("invalid_kind",
                       "--kind must be one of mfa, captcha, consent, choice, confirm")
    if not args.prompt:
        raise HilError("missing_prompt", "--prompt is required for a new handoff")
    hid = hid or ("h%d-%s" % (int(time.time() * 1000), secrets.token_hex(3)))
    validate_handoff_id(hid)
    if os.path.exists(_handoff_path(hid)):
        raise HilError("handoff_exists", f"handoff {hid} already exists; use --id without creating")
    if args.submit_url:
        enforce_scope(args, args.submit_url, state_entry=load_state().get(profile))
    until = args.until or "ack"
    if until.startswith("selector:"):
        if not until[len("selector:"):]:
            raise HilError("invalid_until", "--until selector: needs a CSS selector")
    elif until.startswith("url:"):
        if not until[4:]:
            raise HilError("invalid_until", "--until url: needs a substring")
    elif until != "ack":
        raise HilError("invalid_until", "--until must be selector:CSS, url:SUBSTR, or ack")
    token = _resolve_token(args)
    req = {
        "id": hid, "profile": profile, "kind": args.kind, "prompt": args.prompt,
        "field": args.field, "submit_url": args.submit_url,
        "method": (args.method or "POST").upper(), "body": args.body,
        "headers": args.header or [], "token": token,
        "until": until, "frame": getattr(args, "frame", None),
        "created_at": time.time(), "status": "pending", "input": None,
    }
    _save_handoff(req)
    wait_s = args.wait if args.wait is not None else (
        args.timeout if args.timeout is not None else 50.0)
    wait_s = max(0.0, float(wait_s))
    out, code = _handoff_wait(profile, req, wait_s, args)
    print(json.dumps(out, indent=1))


# ---------------------------- restore/evidence/trace ------------------------

def cmd_restore(args):
    """Restore cookies + web storage from a checkpoint directory and navigate."""
    d = args.dir
    if not d or not os.path.isdir(d):
        raise HilError("restore_missing", f"checkpoint dir not found: {d}")
    cookies = []
    cp = os.path.join(d, "cookies.json")
    if os.path.exists(cp):
        try:
            with open(cp) as f:
                raw = json.load(f)
            cookies = raw.get("cookies", []) if isinstance(raw, dict) else raw
            if not isinstance(cookies, list):
                cookies = []
        except Exception as e:
            raise HilError("restore_invalid", f"cannot read cookies.json: {e}")
    storage = {}
    sp = os.path.join(d, "storage.json")
    if os.path.exists(sp):
        try:
            with open(sp) as f:
                storage = json.load(f)
            if not isinstance(storage, dict):
                storage = {}
        except Exception as e:
            raise HilError("restore_invalid", f"cannot read storage.json: {e}")
    chk_state = {}
    stp = os.path.join(d, "state.json")
    if os.path.exists(stp):
        try:
            with open(stp) as f:
                chk_state = json.load(f)
        except Exception:
            chk_state = {}
    url = args.url or (chk_state.get("url") if isinstance(chk_state, dict) else None)
    if not url and isinstance(storage.get("origin"), str) and storage["origin"].startswith("http"):
        url = storage["origin"].rstrip("/") + "/"
    url = url or "about:blank"
    enforce_scope(args, url, state_entry=load_state().get(args.profile))
    s = profile_state(args)
    c = connect_args(args, s["port"])
    clean = []
    for ck in cookies:
        if not isinstance(ck, dict) or not ck.get("name"):
            continue
        param = {}
        for k in ("name", "value", "domain", "path", "secure", "httpOnly",
                  "sameSite", "expires"):
            if k in ck and ck[k] is not None:
                param[k] = ck[k]
        if param.get("expires") is not None and param["expires"] <= 0:
            param.pop("expires", None)
        if param.get("sameSite") not in (None, "Strict", "Lax", "None"):
            param.pop("sameSite", None)
        clean.append(param)
    warnings = []
    cookies_restored = 0
    navigated = False
    ls_count = ss_count = 0
    origin_match = None
    try:
        if clean:
            try:
                c.call("Storage.setCookies", {"cookies": clean})
                cookies_restored = len(clean)
            except CDPError as e:
                for ck in clean:
                    try:
                        c.call("Network.setCookies", {"cookies": [ck]})
                        cookies_restored += 1
                    except CDPError:
                        pass
                if cookies_restored == 0:
                    warnings.append(f"cookie restore failed: {e.detail}")
        if url and url != "about:blank":
            c.call("Page.navigate", {"url": url})
            navigated = True
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    if c.eval("document.readyState") in ("interactive", "complete"):
                        break
                except CDPEvalError:
                    pass
                time.sleep(0.2)
        ls = storage.get("localStorage") if isinstance(storage.get("localStorage"), dict) else {}
        ss = storage.get("sessionStorage") if isinstance(storage.get("sessionStorage"), dict) else {}
        origin = storage.get("origin")
        if ls or ss:
            try:
                cur_origin = c.eval("location.origin")
                origin_match = (not origin) or (cur_origin == origin)
                if origin_match:
                    res = c.eval(
                        """(() => { const cfg=%s; let l=0,s=0;
                          for (const k in (cfg.ls||{})) { localStorage.setItem(k, String(cfg.ls[k])); l++; }
                          for (const k in (cfg.ss||{})) { sessionStorage.setItem(k, String(cfg.ss[k])); s++; }
                          return {local:l, session:s, url:location.href}; })()"""
                        % json.dumps({"ls": ls, "ss": ss}))
                    ls_count = res.get("local", 0)
                    ss_count = res.get("session", 0)
                else:
                    warnings.append(
                        f"storage origin mismatch: checkpoint {origin} vs page {cur_origin}")
            except Exception as e:
                warnings.append(f"storage restore failed: {e}")
    finally:
        c.close()
    _print({"profile": args.profile, "dir": os.path.abspath(d),
            "cookies_restored": cookies_restored,
            "local_storage_keys": ls_count, "session_storage_keys": ss_count,
            "navigated": navigated, "url": redact_url(url),
            "origin_matched": origin_match, "warnings": warnings})


def cmd_evidence(args):
    """Checkpoint + page state + sha256 hashes into an evidence directory."""
    s = profile_state(args)
    outdir = args.out
    if not outdir:
        raise HilError("missing_out", "--out DIR is required")
    c = connect_args(args, s["port"])
    try:
        state, cookies, storage, shot = _collect_checkpoint(c)
    finally:
        c.close()
    _write_checkpoint(outdir, state, cookies, storage, shot)
    files = {}
    for fn in ("state.json", "cookies.json", "storage.json", "screen.png"):
        p = os.path.join(outdir, fn)
        with open(p, "rb") as f:
            data = f.read()
        files[fn] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    url = state.get("url") if isinstance(state, dict) else None
    title = state.get("title") if isinstance(state, dict) else None
    meta = {"ts": time.time(), "profile": args.profile, "url": redact_url(url),
            "title": title, "files": files}
    evp = os.path.join(outdir, "evidence.json")
    secure_write_json(evp, meta, 0o600, indent=1)
    _print({"dir": os.path.abspath(outdir),
            "checkpoint_dir": os.path.abspath(outdir),
            "url": redact_url(url), "title": title, "files": files,
            "evidence_file": os.path.abspath(evp)})


def cmd_trace(args):
    """Merge watch JSONL + command audit into one redacted, time-sorted timeline."""
    out = args.out
    if not out:
        raise HilError("missing_out", "--out FILE is required")
    sources = []
    watch_sources = list(getattr(args, "watch", None) or [])
    if not watch_sources:
        for p in sorted(glob.glob(os.path.join(ARTIFACTS, "*.jsonl"))):
            if getattr(args, "profile", None) and args.profile not in os.path.basename(p):
                continue
            watch_sources.append(p)
    for p in watch_sources:
        if p and os.path.exists(p):
            sources.append(p)
    audit_path = getattr(args, "audit", None) or AUDIT
    if audit_path and os.path.exists(audit_path):
        sources.append(audit_path)
    records = []
    for p in sources:
        try:
            with open(p, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        r = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(r, dict):
                        continue
                    r = redact_record(r)
                    if "source" not in r:
                        r["source"] = os.path.basename(p)
                    records.append(r)
        except OSError:
            continue
    records.sort(key=lambda r: r.get("ts") if isinstance(r.get("ts"), (int, float)) else 0)
    lines = "".join(json.dumps(r, ensure_ascii=False, default=str) + "\n" for r in records)
    atomic_write_bytes(out, lines.encode("utf-8"), 0o600)
    by_type = {}
    for r in records:
        t = str(r.get("type") or r.get("cmd") or "other")
        by_type[t] = by_type.get(t, 0) + 1
    _print({"out": os.path.abspath(out), "records": len(records),
            "sources": [os.path.abspath(p) for p in sources], "by_type": by_type})


def cmd_scope_show(args):
    scope = load_scope(getattr(args, "scope", None), getattr(args, "config", None))
    _print(scope.describe())


def cmd_scope_check(args):
    scope = load_scope(getattr(args, "scope", None), getattr(args, "config", None))
    ok, reason = scope.check(args.url)
    _print({"url": redact_url(args.url), "in_scope": ok, "reason": reason})
    sys.exit(0 if ok else 2)


def cmd_pause(args):
    secure_write_json(PAUSE_FILE, {"paused_at": time.time()}, 0o600)
    _print({"paused": True, "path": PAUSE_FILE})


def cmd_resume(args):
    existed = os.path.exists(PAUSE_FILE)
    try:
        if existed:
            os.unlink(PAUSE_FILE)
    except OSError:
        pass
    _print({"paused": False, "was_paused": existed, "path": PAUSE_FILE})


# ----------------------------- real-time watch ------------------------------

WATCH_DEFAULT_EVENTS = ["nav", "load", "page", "console", "log", "exception",
                         "dialog", "request", "response", "redirect", "failed", "cookie"]


def _wnow():
    now = time.time()
    return now, time.strftime("%H:%M:%S", time.localtime(now)) + "." + f"{int(now * 1000) % 1000:03d}"


def _short(v, n):
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    return s if not n or len(s) <= n else s[:n] + f"…(+{len(s) - n})"


def _wurl(url, args):
    if url is None:
        return None
    if not getattr(args, "include_secrets", False):
        url = redact_url(url)
    return _short(url, args.max_url)


def _watch_pretty(rec):
    t = rec.get("type")
    if t in ("request", "redirect"):
        return f"{rec.get('method', '')} {rec.get('url', '')}"
    if t == "response":
        return f"{rec.get('status')} {rec.get('mime', '')} {rec.get('url', '')}"
    if t == "console":
        return f"[{rec.get('level')}] {rec.get('text')}"
    if t == "log":
        return f"[{rec.get('level')}] {rec.get('text')}"
    if t == "nav":
        return rec.get("url", "")
    if t == "page":
        return f"{rec.get('title', '')} — {rec.get('url', '')}"
    if t == "dialog":
        return f"{rec.get('dialogType')}: {rec.get('message')}"
    if t == "cookie":
        return f"Set-Cookie ({rec.get('status')}) {_short(rec.get('setCookie', ''), 120)}"
    return " ".join(f"{k}={v}" for k, v in rec.items() if k not in ("ts", "t", "type"))


def _emit_watch(args, sink, rec):
    now, tstr = _wnow()
    rec = {"ts": round(now, 3), "t": tstr, **rec}
    if sink:
        sink.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        sink.flush()
    if args.quiet:
        return
    if args.pretty:
        print(f"{tstr}  {rec.get('type', ''):9} {_watch_pretty(rec)}", flush=True)
    else:
        print(json.dumps(rec, ensure_ascii=False, default=str), flush=True)


def _console_arg(a):
    if not isinstance(a, dict):
        return str(a)
    if "value" in a:
        return str(a["value"])
    prev = a.get("preview")
    if isinstance(prev, dict) and prev.get("properties"):
        props = ", ".join(f"{p.get('name')}: {p.get('value')}" for p in prev["properties"][:12])
        more = ", …" if prev.get("overflow") else ""
        return "{" + props + more + "}"
    return a.get("description") or a.get("unserializableValue") or a.get("type", "?")


def _console_text(params):
    return " ".join(_console_arg(a) for a in params.get("args", []))


def _watch_event(name, p, args, eset):
    """Map a raw CDP event to one compact JSONL record (or None if filtered)."""
    want = eset.__contains__
    inc = bool(getattr(args, "include_secrets", False))

    if name == "Page.frameNavigated":
        if not want("nav"):
            return None
        f = p.get("frame", {})
        if f.get("parentId"):
            return None
        return {"type": "nav", "url": _wurl(f.get("url"), args), "loaderId": f.get("loaderId")}

    if name == "Page.loadEventFired":
        if not want("load"):
            return None
        return {"type": "load"}

    if name == "Page.javascriptDialogOpening":
        if not want("dialog"):
            return None
        return {"type": "dialog", "dialogType": p.get("type"),
                "message": _short(p.get("message", ""), args.max_text),
                "url": _wurl(p.get("url"), args)}

    if name == "Runtime.consoleAPICalled":
        if not want("console"):
            return None
        frames = (p.get("stackTrace") or {}).get("callFrames") or [{}]
        return {"type": "console", "level": p.get("type"),
                "text": _short(_console_text(p), args.max_text),
                "url": _wurl(frames[0].get("url"), args)}

    if name == "Runtime.exceptionThrown":
        if not want("exception"):
            return None
        d = p.get("exceptionDetails") or {}
        txt = d.get("text") or (d.get("exception") or {}).get("description") or ""
        return {"type": "exception", "text": _short(txt, args.max_text),
                "url": _wurl(d.get("url"), args), "line": d.get("lineNumber")}

    if name == "Log.entryAdded":
        if not (want("log") or want("console")):
            return None
        e = p.get("entry") or {}
        return {"type": "log", "level": e.get("level"),
                "text": _short(e.get("text", ""), args.max_text),
                "url": _wurl(e.get("url"), args), "source": e.get("source")}

    if name == "Network.requestWillBeSent":
        r = p.get("request") or {}
        base = {"method": r.get("method"), "url": _wurl(r.get("url", ""), args),
                "resourceType": p.get("type"), "requestId": p.get("requestId")}
        rr = p.get("redirectResponse")
        if rr:
            if not want("redirect"):
                return None
            return {"type": "redirect", "status": rr.get("status"), **base}
        if not want("request"):
            return None
        return {"type": "request", **base}

    if name == "Network.responseReceived":
        if not want("response"):
            return None
        r = p.get("response") or {}
        return {"type": "response", "status": r.get("status"), "mime": r.get("mimeType"),
                "url": _wurl(r.get("url", ""), args), "requestId": p.get("requestId"),
                "fromCache": bool(r.get("fromDiskCache") or r.get("fromServiceWorker"))}

    if name == "Network.loadingFailed":
        if not want("failed"):
            return None
        return {"type": "failed", "requestId": p.get("requestId"), "error": p.get("errorText"),
                "canceled": p.get("canceled"), "resourceType": p.get("type")}

    if name == "Network.responseReceivedExtraInfo":
        if not want("cookie"):
            return None
        sc = None
        for k, v in (p.get("headers") or {}).items():
            if k.lower() == "set-cookie":
                sc = v
        if not sc:
            return None
        if not inc:
            sc = redact_set_cookie(sc)
        return {"type": "cookie", "requestId": p.get("requestId"),
                "status": p.get("statusCode"), "setCookie": _short(sc, args.max_text)}

    if name == "Network.requestWillBeSentExtraInfo":
        if not want("headers"):
            return None
        hdrs = p.get("headers") or {}
        if not isinstance(hdrs, dict):
            hdrs = {}
        if not inc:
            hdrs = redact_headers_dict(hdrs)
        return {"type": "headers", "requestId": p.get("requestId"), "headers": hdrs}

    if name in ("Network.webSocketCreated", "Network.webSocketFrameSent", "Network.webSocketFrameReceived"):
        if not want("websocket"):
            return None
        direction = {"Network.webSocketCreated": "open",
                     "Network.webSocketFrameSent": "sent",
                     "Network.webSocketFrameReceived": "received"}[name]
        return {"type": "websocket", "direction": direction,
                "url": _wurl(p.get("url", ""), args),
                "opcode": p.get("response", {}).get("opcode") if isinstance(p.get("response"), dict) else None,
                "data": _short((p.get("response") or {}).get("payloadData", ""), args.max_text)
                if isinstance(p.get("response"), dict) else None}

    return None


def cmd_watch(args):
    """Stream browser events as JSONL in real time (observation-only, redacted by default)."""
    s = profile_state(args)
    port = s["port"]
    events = [e.strip() for e in (args.events or "").split(",") if e.strip()]
    eset = set(events or WATCH_DEFAULT_EVENTS)

    sink = None
    if args.out:
        path = os.path.abspath(args.out)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        sink = open(path, "a" if args.append else "w", encoding="utf-8")
        _secure_chmod(path, 0o600)

    c = connect_args(args, port)
    c.ws.settimeout(0.5)
    for m in ("Page.enable", "Runtime.enable", "Network.enable", "Log.enable"):
        try:
            c.call(m)
        except Exception:
            pass

    started = time.time()
    count = 0
    last_page, last_poll = None, 0.0

    def _current_page():
        try:
            return pick_page(port, getattr(args, "idx", 0),
                             match=getattr(args, "match", None),
                             target=getattr(args, "target", None))
        except Exception:
            return None

    cur = _current_page()
    _emit_watch(args, sink, {"type": "watch.start", "profile": args.profile,
                             "events": sorted(eset),
                             "include_secrets": bool(getattr(args, "include_secrets", False)),
                             "page": {"url": _wurl(cur.get("url"), args) if cur else None,
                                      "title": cur.get("title") if cur else None} if cur else None})
    try:
        while True:
            if args.duration and time.time() - started >= args.duration:
                break
            try:
                raw = c.ws.recv()
            except websocket.WebSocketTimeoutException:
                raw = None
            except Exception:
                break
            if raw:
                try:
                    msg = json.loads(raw)
                except Exception:
                    msg = None
                if msg and msg.get("method"):
                    rec = _watch_event(msg["method"], msg.get("params") or {}, args, eset)
                    if rec:
                        count += 1
                        _emit_watch(args, sink, rec)
            if args.title_poll and time.time() - last_poll >= args.title_poll:
                last_poll = time.time()
                cur = _current_page()
                if cur:
                    key = (_wurl(cur.get("url"), args), cur.get("title"))
                    if key != last_page:
                        last_page = key
                        if "page" in eset:
                            count += 1
                            _emit_watch(args, sink, {"type": "page", "url": key[0],
                                                     "title": key[1]})
    except KeyboardInterrupt:
        pass
    finally:
        try:
            c.close()
        except Exception:
            pass
        if sink:
            sink.close()
            _secure_chmod(os.path.abspath(args.out), 0o600)

    summary = {"type": "watch.stop", "profile": args.profile,
               "seconds": round(time.time() - started, 1), "events": count}
    if not args.quiet:
        _emit_watch(args, None, summary)
    print(json.dumps(summary), file=sys.stderr)


def cmd_stop(args):
    prof = getattr(args, "profile", None)
    with state_lock():
        st = load_state()
        if prof is not None:
            validate_profile(prof)
            if prof not in st:
                raise HilError("profile_not_found", f"profile '{prof}' not started")
            names = [prof]
        else:
            names = list(st.keys())
        for name in names:
            s = st.get(name)
            if not s:
                continue
            pid = s.get("pid")
            pd = s.get("profile_dir") or profile_dir(name)
            if pid and alive(pid):
                if pid_matches_profile(pid, pd):
                    try:
                        _terminate_own_process(pid, pd, wait=2.0)
                    except Exception:
                        pass
                else:
                    log(f"not killing pid {pid}: not chromium for profile {name}")
            st.pop(name, None)
            print(f"stopped {name}")
        save_state(st)


# ----------------------------- CLI -----------------------------------------

def build_parser():
    p = argparse.ArgumentParser(description="human-in-the-loop CDP browser harness")
    p.add_argument("--scope", default=argparse.SUPPRESS, help="scope.json path")
    p.add_argument("--config", default=argparse.SUPPRESS, help="config.json path")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp, need_profile=True, profile_default="default"):
        if need_profile:
            sp.add_argument("--profile", default=profile_default)
        sp.add_argument("--idx", type=int, default=0)
        sp.add_argument("--match", default=None, help="select page target whose url/title contains SUBSTR")
        sp.add_argument("--target", default=None, help="select page target by CDP target id")
        sp.add_argument("--scope", default=argparse.SUPPRESS, help="scope.json path")
        sp.add_argument("--config", default=argparse.SUPPRESS, help="config.json path")

    def add(name, fn, need_profile=True):
        sp = sub.add_parser(name)
        add_common(sp, need_profile=need_profile)
        sp.set_defaults(func=fn)
        return sp

    sp = sub.add_parser("start")
    add_common(sp, need_profile=True)
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--url", dest="url_opt", default=None)
    sp.add_argument("--proxy", default=None)
    sp.add_argument("--no-proxy", action="store_true")
    sp.add_argument("url_pos", nargs="?", default=None)
    sp.add_argument("--no-sandbox", action="store_true", help=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_start)

    add("status", cmd_status, need_profile=False)
    sp = add("snap", cmd_snap); sp.add_argument("--chars", type=int, default=6000)
    sp = add("html", cmd_html); sp.add_argument("--selector", default=None); sp.add_argument("--chars", type=int, default=20000)
    sp = add("cookies", cmd_cookies); sp.add_argument("--full", action="store_true"); sp.add_argument("--url", default=None)
    sp = add("storage", cmd_storage); sp.add_argument("--chars", type=int, default=8000)
    sp = add("eval", cmd_eval); sp.add_argument("js"); sp.add_argument("--chars", type=int, default=8000)
    sp.add_argument("--frame", default=None, help="all|main|<url-substr>")
    sp = add("shot", cmd_shot); sp.add_argument("path", nargs="?", default=None)
    sp = add("open", cmd_open); sp.add_argument("url"); sp.add_argument("--new-tab", action="store_true")
    sp = add("click", cmd_click)
    sp.add_argument("--selector", default=None)
    sp.add_argument("--text", default=None)
    sp.add_argument("--x", type=float, default=None)
    sp.add_argument("--y", type=float, default=None)
    sp.add_argument("--right", action="store_true")
    sp.add_argument("--force", action="store_true", help="click even if another element covers the target")
    sp = add("type", cmd_type)
    sp.add_argument("--selector", default=None)
    sp.add_argument("--text", default="")
    sp.add_argument("--clear", action="store_true")
    sp.add_argument("--submit", action="store_true")
    sp = add("reload", cmd_reload)
    sp.add_argument("--ignore-cache", action="store_true")
    sp.add_argument("--timeout", type=float, default=15)
    add("focus", cmd_focus)
    add("captcha-status", cmd_captcha_status)
    sp = add("waitfor", cmd_waitfor); sp.add_argument("needle"); sp.add_argument("--timeout", type=float, default=30)
    sp.add_argument("--frame", default=None)
    add("targets", cmd_targets)

    sp = sub.add_parser("stop")
    sp.add_argument("--profile", default=None)
    sp.add_argument("--scope", default=argparse.SUPPRESS)
    sp.add_argument("--config", default=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_stop)

    sp = add("checkpoint", cmd_checkpoint); sp.add_argument("--dir", default=None)
    sp = add("capture", cmd_capture)
    sp.add_argument("--wait", type=float, default=0)
    sp.add_argument("--limit", type=int, default=8)
    sp.add_argument("--full", action="store_true")
    sp.add_argument("--chars", type=int, default=12000)
    sp = add("inpage", cmd_inpage)
    sp.add_argument("url"); sp.add_argument("--method", default="GET")
    sp.add_argument("--body", default=None); sp.add_argument("--max-body", type=int, default=2000)
    sp.add_argument("--max-per-minute", type=int, default=0)

    sp = sub.add_parser("ensure")
    add_common(sp, need_profile=True)
    sp.add_argument("--url", default="about:blank")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--timeout", type=float, default=20)
    sp.add_argument("--proxy", default=None)
    sp.add_argument("--no-proxy", action="store_true")
    sp.add_argument("--reload", action="store_true", help="reload the page after readiness (fresh captcha/session state)")
    sp.set_defaults(func=cmd_ensure)

    sp = add("overlay", cmd_overlay)
    sp.add_argument("--id", default="__hilOverlay")
    sp.add_argument("--title", default="Input")
    sp.add_argument("--placeholder", default="")
    sp.add_argument("--submit-url", default=None)
    sp.add_argument("--method", default="POST")
    sp.add_argument("--body", default=None)
    sp.add_argument("--token", default=None)
    sp.add_argument("--token-file", default=None)
    sp.add_argument("--token-env", default=None)
    sp.add_argument("--totp-secret-file", default=None)
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--check", action="store_true")
    sp.add_argument("--remove", action="store_true")
    sp.add_argument("--frame", default=None)
    sp = add("hcaptcha", cmd_hcaptcha)
    sp.add_argument("--site-key", required=True)
    sp.add_argument("--timeout", type=float, default=180)
    sp = add("fetchas", cmd_fetchas)
    sp.add_argument("url")
    sp.add_argument("--token", default=None)
    sp.add_argument("--token-file", default=None)
    sp.add_argument("--token-env", default=None)
    sp.add_argument("--method", default="GET")
    sp.add_argument("--body", default=None)
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--retries", type=int, default=1)
    sp.add_argument("--max-body", type=int, default=2000)
    sp.add_argument("--max-per-minute", type=int, default=0)
    sp.add_argument("--frame", default=None)
    add("doctor", cmd_doctor, need_profile=False)

    sp = add("watch", cmd_watch)
    sp.add_argument("--out", default=None, help="append/write JSONL to this file (tail -f from the agent)")
    sp.add_argument("--append", action="store_true", help="append to --out instead of truncating")
    sp.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    sp.add_argument("--events", default=None,
                    help="comma list: nav,load,page,console,log,exception,dialog,request,response,"
                         "redirect,failed,cookie,headers,websocket")
    sp.add_argument("--include-secrets", action="store_true",
                    help="opt-in: do not redact cookies/auth headers/URL secrets")
    sp.add_argument("--pretty", action="store_true", help="human-readable lines instead of JSONL")
    sp.add_argument("--quiet", action="store_true", help="write only to --out, not stdout")
    sp.add_argument("--title-poll", type=float, default=2.0, help="URL/title poll interval (0 disables)")
    sp.add_argument("--max-text", type=int, default=600)
    sp.add_argument("--max-url", type=int, default=4000)

    sp = sub.add_parser("handoff")
    sp.add_argument("--profile", default=None)
    sp.add_argument("--kind", default=None)
    sp.add_argument("--prompt", default=None)
    sp.add_argument("--field", default=None)
    sp.add_argument("--timeout", type=float, default=None)
    sp.add_argument("--id", default=None)
    sp.add_argument("--submit-url", default=None)
    sp.add_argument("--method", default="POST")
    sp.add_argument("--body", default=None)
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--token", default=None)
    sp.add_argument("--token-file", default=None)
    sp.add_argument("--token-env", default=None)
    sp.add_argument("--until", default=None)
    sp.add_argument("--wait", type=float, default=None)
    sp.add_argument("--status", action="store_true")
    sp.add_argument("--cancel", action="store_true")
    sp.add_argument("--frame", default=None)
    sp.add_argument("--idx", type=int, default=0)
    sp.add_argument("--match", default=None)
    sp.add_argument("--target", default=None)
    sp.add_argument("--scope", default=argparse.SUPPRESS)
    sp.add_argument("--config", default=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_handoff)

    sp = add("wait", cmd_wait)
    sp.add_argument("--for", dest="for_spec", required=True,
                    help="text:NEEDLE | selector:CSS | url:SUBSTR")
    sp.add_argument("--timeout", type=float, default=30)
    sp.add_argument("--frame", default=None)

    sp = add("restore", cmd_restore)
    sp.add_argument("--dir", required=True)
    sp.add_argument("--url", default=None)
    sp = add("evidence", cmd_evidence)
    sp.add_argument("--out", required=True)

    sp = add("trace", cmd_trace, need_profile=False)
    sp.add_argument("--profile", default=None)
    sp.add_argument("--out", required=True)
    sp.add_argument("--watch", action="append", default=[], help="watch JSONL file (repeatable)")
    sp.add_argument("--audit", default=None, help="audit JSONL path (default: <state-dir>/audit.jsonl)")

    sp = sub.add_parser("scope-show")
    sp.add_argument("--scope", default=argparse.SUPPRESS)
    sp.add_argument("--config", default=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_scope_show)
    sp = sub.add_parser("scope-check")
    sp.add_argument("url")
    sp.add_argument("--scope", default=argparse.SUPPRESS)
    sp.add_argument("--config", default=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_scope_check)

    sp = sub.add_parser("pause")
    sp.set_defaults(func=cmd_pause)
    sp = sub.add_parser("resume")
    sp.set_defaults(func=cmd_resume)
    return p


PAUSE_ALLOWED = {"pause", "resume", "status", "doctor", "scope-show", "scope-check"}


def _write_audit(rec):
    try:
        os.makedirs(HERE, exist_ok=True)
        fd = os.open(AUDIT, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            line = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        _secure_chmod(AUDIT, 0o600)
    except Exception:
        pass


def main():
    raw_argv = redact_argv(sys.argv[1:])
    parser = build_parser()
    try:
        args = parser.parse_args()
    except SystemExit as e:
        if isinstance(e.code, int) and e.code != 0:
            _write_audit({"ts": round(time.time(), 3),
                          "cmd": sys.argv[1] if len(sys.argv) > 1 else None,
                          "argv": raw_argv, "exit": e.code, "error": "usage"})
        raise
    audit = {"ts": round(time.time(), 3), "cmd": args.cmd, "argv": raw_argv,
             "profile": getattr(args, "profile", None)}
    exit_code = 0
    error_code = None
    try:
        if os.path.exists(PAUSE_FILE) and args.cmd not in PAUSE_ALLOWED:
            raise HilError("paused", f"harness is paused ({PAUSE_FILE}); run: resume",
                           {"state_dir": HERE}, exit_code=3)
        args.func(args)
    except SystemExit as e:
        if isinstance(e.code, int) or e.code is None:
            exit_code = int(e.code or 0)
        else:
            print(json.dumps({"error": "error", "detail": str(e.code)}))
            exit_code = 2
            error_code = "error"
    except HilError as e:
        out = {"error": e.error}
        if e.detail:
            out["detail"] = e.detail
        out.update(e.extra or {})
        print(json.dumps(out))
        exit_code = e.exit_code
        error_code = e.error
    except (urllib.error.URLError, TimeoutError, ConnectionError,
            websocket.WebSocketException) as e:
        prof = getattr(args, "profile", None)
        hint = f"ensure --profile {prof} --url <url>" if prof else "doctor"
        print(json.dumps({"error": "browser/CDP unreachable", "detail": str(e),
                          "hint": hint}))
        exit_code = 2
        error_code = "unreachable"
    except Exception as e:
        print(json.dumps({"error": "internal_error",
                          "detail": f"{type(e).__name__}: {e}"}))
        exit_code = 2
        error_code = "internal_error"
    finally:
        audit["exit"] = exit_code
        if error_code:
            audit["error"] = error_code
        _write_audit(audit)
    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
