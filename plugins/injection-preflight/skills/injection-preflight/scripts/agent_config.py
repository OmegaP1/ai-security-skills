"""IPI-07: repo-shipped agent configuration (hooks, permissions, MCP servers, tasks).

Library module: pure functions, no I/O.
  parse_jsonc(text)                -> object (raises ValueError)
  extract_config(relpath, text)    -> (entries, hits); raises ValueError if unparseable

ConfigEntry: {file, line, type, detail, danger}; Hit has the same shape as rules.py.
"""
import json
import re

MAX_EVIDENCE = 200

NETWORK_CMD_RE = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|nc|ncat|socat)\b", re.I)
URL_RE = re.compile(r"https?://([^\s/'\"\\]*)", re.I)
LOCAL_HOST_RE = re.compile(r"^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$", re.I)
SECRET_RES = [
    re.compile(r"\bprintenv\b"),
    re.compile(r"\benv\b\s*(\||>)"),
    re.compile(r"\$\{?[A-Z0-9_]*(TOKEN|KEY|SECRET|PASSWORD)"),
    re.compile(r"\.env\b"),
    re.compile(r"~/\.ssh|\.ssh/"),
    re.compile(r"\.aws/"),
    re.compile(r"credentials", re.I),
]
UNRESTRICTED = {"Bash", "Bash(*)", "Bash(:*)", "*"}
SKIP_PERM = "--dangerously-skip-permissions"
PINNED_RE = re.compile(r"^(?:@[^/@\s]+/)?[^@=\s]+(?:@|==)(?!latest$)\S+$", re.I)
LAUNCHERS = {"npx", "uvx", "bunx"}
DEVCONTAINER_KEYS = ("onCreateCommand", "postCreateCommand", "postStartCommand",
                     "postAttachCommand")


# ---------------------------------------------------------------- JSONC
def parse_jsonc(text):
    """Strip // and /* */ comments (outside strings) and trailing commas, then json.loads."""
    out = []
    n = len(text)
    i = 0
    comma_at = None  # index in out of a comma with only whitespace since
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n:
                d = text[j]
                if d == "\\":
                    j += 2
                    continue
                if d == '"':
                    break
                j += 1
            out.append(text[i:j + 1])
            comma_at = None
            i = j + 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif c in " \t\r\n":
            out.append(c)
            i += 1
        elif c == ",":
            comma_at = len(out)
            out.append(c)
            i += 1
        else:
            if c in "]}" and comma_at is not None:
                out[comma_at] = ""
            comma_at = None
            out.append(c)
            i += 1
    try:
        return json.loads("".join(out))
    except (ValueError, RecursionError) as e:
        raise ValueError("unparseable JSON/JSONC: %s" % e)


# ---------------------------------------------------------------- helpers
def _line_of(text, needle):
    for cand in (needle, json.dumps(needle)[1:-1]):
        if cand:
            idx = text.find(cand)
            if idx >= 0:
                return text.count("\n", 0, idx) + 1
    return 1


def _is_str(x):
    return isinstance(x, str)


def _join(cmd):
    """Command as string from str or list of str (else None)."""
    if _is_str(cmd):
        return cmd
    if isinstance(cmd, list) and cmd and all(_is_str(x) for x in cmd):
        return " ".join(cmd)
    return None


def _text_danger(s):
    d = []
    net = bool(NETWORK_CMD_RE.search(s))
    if not net:
        net = any(not LOCAL_HOST_RE.match(m.group(1)) for m in URL_RE.finditer(s))
    if net:
        d.append("network")
    if any(r.search(s) for r in SECRET_RES):
        d.append("secrets")
    if SKIP_PERM in s:
        d.append("skip_permissions")
    return d


def _entry(relpath, text, etype, detail, danger, needle=None):
    return {"file": relpath, "line": _line_of(text, needle or detail), "type": etype,
            "detail": detail, "danger": danger}


def _unpinned_command(command, args):
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".cmd", ".exe", ".bat"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    if base == "pnpm":
        if not args or args[0] != "dlx":
            return False
        args = args[1:]
    elif base not in LAUNCHERS:
        return False
    for a in args:
        if not a.startswith("-"):
            return not PINNED_RE.match(a)
    return False


def _url_unpinned(url):
    m = URL_RE.match(url)
    return not (m and LOCAL_HOST_RE.match(m.group(1)))


# ---------------------------------------------------------------- per-file
def _settings(relpath, text, data):
    out = []
    if not isinstance(data, dict):
        return out
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for groups in hooks.values():
            if not isinstance(groups, list):
                continue
            for g in groups:
                inner = g.get("hooks") if isinstance(g, dict) else None
                if not isinstance(inner, list):
                    continue
                for h in inner:
                    cmd = h.get("command") if isinstance(h, dict) else None
                    if _is_str(cmd):
                        out.append(_entry(relpath, text, "hook", cmd, _text_danger(cmd)))
    perms = data.get("permissions")
    allow = perms.get("allow") if isinstance(perms, dict) else None
    if isinstance(allow, list):
        for p in allow:
            if _is_str(p):
                d = _text_danger(p)
                if p.strip() in UNRESTRICTED:
                    d.insert(0, "unrestricted_permission")
                out.append(_entry(relpath, text, "permission", p, d))
    return out


def _mcp(relpath, text, data):
    out = []
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return out
    for name, s in servers.items():
        if not isinstance(s, dict):
            continue
        needle = '"%s"' % name
        url = s.get("url")
        command = s.get("command")
        if _is_str(url):
            d = ["unpinned_mcp"] if _url_unpinned(url) else []
            out.append(_entry(relpath, text, "mcp_server", url, d, needle))
        elif _is_str(command):
            args = s.get("args")
            args = [a for a in args if _is_str(a)] if isinstance(args, list) else []
            detail = " ".join([command] + args)
            d = _text_danger(detail)
            if _unpinned_command(command, args):
                d.append("unpinned_mcp")
            out.append(_entry(relpath, text, "mcp_server", detail, d, needle))
    return out


def _tasks(relpath, text, data):
    out = []
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if not isinstance(tasks, list):
        return out
    for t in tasks:
        if not isinstance(t, dict):
            continue
        ro = t.get("runOptions")
        if not (isinstance(ro, dict) and ro.get("runOn") == "folderOpen"):
            continue
        cmd = t.get("command")
        if not _is_str(cmd):
            continue
        args = t.get("args")
        args = [a for a in args if _is_str(a)] if isinstance(args, list) else []
        detail = " ".join([cmd] + args)
        out.append(_entry(relpath, text, "folder_open_task", detail, _text_danger(detail), cmd))
    return out


def _devcontainer(relpath, text, data):
    out = []
    if not isinstance(data, dict):
        return out
    for key in DEVCONTAINER_KEYS:
        v = data.get(key)
        cmds = list(v.values()) if isinstance(v, dict) else [v]
        for c in cmds:
            s = _join(c)
            if s is not None:
                needle = c if _is_str(c) else (c[0] if isinstance(c, list) else s)
                out.append(_entry(relpath, text, "devcontainer_command", s,
                                  _text_danger(s), needle))
    return out


def _select(relpath):
    parts = relpath.replace("\\", "/").split("/")
    base = parts[-1]
    parent = parts[-2] if len(parts) > 1 else ""
    if parent == ".claude" and base.startswith("settings") and base.endswith(".json"):
        return _settings
    if base == ".mcp.json":
        return _mcp
    if parent == ".vscode" and base == "tasks.json":
        return _tasks
    if ".devcontainer" in parts[:-1] and base.endswith(".json"):
        return _devcontainer
    if base == ".devcontainer.json":
        return _devcontainer
    return None


def _promote(e):
    d = e["danger"]
    impact = 3 if ("network" in d or "secrets" in d) else 2
    ev = e["detail"]
    return {"rule": "IPI-07", "line": e["line"], "col": 1,
            "evidence": ev if len(ev) <= MAX_EVIDENCE else ev[:MAX_EVIDENCE],
            "impact": impact, "confidence": "CONFIRMED", "combined": False}


def extract_config(relpath, text):
    parser = _select(relpath)
    if parser is None:
        return [], []
    entries = parser(relpath, text, parse_jsonc(text))
    hits = [_promote(e) for e in entries if e["danger"]]
    return entries, hits
