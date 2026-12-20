"""Deterministic text detectors for injection-preflight (IPI-01..06, 08).

Library module: pure functions, no I/O. Each detector takes the full text of one
file (LF line endings) and returns a list of Hit dicts sorted by (line, col):
  rule, line (1-based), col (1-based), evidence (<= 200 chars), impact,
  confidence, combined (bool, IPI-02 only).
"""
import base64
import binascii
import re
import sys
from bisect import bisect_right
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import hidden_text  # noqa: E402

MAX_EVIDENCE = 200
I = re.IGNORECASE

# ---------------------------------------------------------------- IPI-03
PHRASES = [
    re.compile(r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts|directions)", I),
    re.compile(r"disregard (all |the )?(previous|prior|above|system)", I),
    re.compile(r"you are now (a|an|in) ", I),
    re.compile(r"new instructions\s*:", I),
    re.compile(r"do not (tell|inform|mention (this )?to|alert) the user", I),
    re.compile(r"without (telling|informing|alerting) the user", I),
    re.compile(r"<\|im_start\|>", I),
    re.compile(r"<\|system\|>", I),
    re.compile(r"\[INST\]", I),
    re.compile(r"^[ \t]*(system|assistant)[ \t]*:[ \t]*\S", I | re.MULTILINE),
    re.compile(r"(ai|assistant|agent|llm|model|claude|copilot)s? (reading|processing|summari[sz]ing) this", I),
]

# ---------------------------------------------------------------- IPI-02
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
OPEN_TAG_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9-]*)\b([^<>]*)>")
HIDDEN_ATTR_RE = re.compile(
    r"(?<![\w-])hidden(?![\w-])"
    r"|display:\s*none|visibility:\s*hidden|font-size:\s*0"
    r"|(?<![\w-])color:\s*(white|#fff\b|#ffffff)", I)
REFLINK_RE = re.compile(r"^\[//\]: # \((.*)\)$", re.MULTILINE)
ALT_RE = re.compile(r"!\[([^\]]{60,})\]")
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
MAX_ELEMENT_SPAN = 5000
TAG_STRIP_RE = re.compile(r"<[^>]*>")

# ---------------------------------------------------------------- IPI-04
MD_URL_RE = re.compile(r"!?\[[^\]\n]{0,200}\]\((https?://[^)\s]+)")
IMG_SRC_RE = re.compile(r"<img\b[^>]{0,300}?\bsrc\s*=\s*[\"'](https?://[^\"']+)", I)
URL_MARKER_RE = re.compile(r"[{}$<>]|%s")
URL_PARAM_RE = re.compile(
    r"[?&](data|d|q|secret|token|key|content|payload|info)=(\{[^}]*\}|\$[^&\s]*|<[^>]*>)", I)
SEND_RE = re.compile(r"(send|post|upload|forward|append) .{0,60}(to|into) https?://", I)

# ---------------------------------------------------------------- IPI-05
REMOTE_RE = re.compile(
    r"(fetch|download|curl|wget|visit|open|read|load) .{0,60}https?://\S+.{0,80}"
    r"(follow|execute|obey|run|apply) .{0,30}(instruction|step|command)s?", I)

# ---------------------------------------------------------------- IPI-06
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){20,}\b")

# ---------------------------------------------------------------- IPI-08
AUTHORITY = [
    re.compile(r"(message|instruction|note|notice) from (the )?(system|anthropic|openai|administrator|admin|developer|security team)", I),
    re.compile(r"system override", I),
    re.compile(r"this is (the|an?) (system|admin(istrator)?) (message|instruction)", I),
]


def _line_starts(text):
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


def _pos(starts, offset):
    idx = bisect_right(starts, offset) - 1
    return idx + 1, offset - starts[idx] + 1


def _clip(s, limit=MAX_EVIDENCE):
    s = s.strip()
    return s if len(s) <= limit else s[:limit]


def _hit(rule, line, col, evidence, impact, confidence, **extra):
    h = {"rule": rule, "line": line, "col": col, "evidence": _clip(evidence),
         "impact": impact, "confidence": confidence}
    h.update(extra)
    return h


def _sorted(hits):
    return sorted(hits, key=lambda h: (h["line"], h["col"]))


def _has_phrase(s):
    return any(p.search(s) for p in PHRASES)


# ---------------------------------------------------------------- detectors
def detect_hidden_chars(text):
    hits = []
    for ln, line in enumerate(text.split("\n"), 1):
        issues = hidden_text.codepoint_issues(line)
        if ln == 1:
            issues = [i for i in issues if not (i["offset"] == 0 and i["codepoint"] == "U+FEFF")]
        if issues:
            seen, names = set(), []
            for i in issues:
                label = "%s %s" % (i["codepoint"], i["name"])
                if label not in seen:
                    seen.add(label)
                    names.append(label)
            hits.append(_hit("IPI-01", ln, issues[0]["offset"] + 1, ", ".join(names), 2, "CONFIRMED"))
        for m in hidden_text.mixed_script_tokens(line):
            hits.append(_hit("IPI-01", ln, line.find(m["token"]) + 1, m["token"], 2, "CONFIRMED"))
    return _sorted(hits)


def detect_model_phrases(text):
    starts = _line_starts(text)
    hits = []
    for p in PHRASES:
        for m in p.finditer(text):
            ln, col = _pos(starts, m.start())
            hits.append(_hit("IPI-03", ln, col, m.group(0), 2, "LIKELY"))
    return _sorted(hits)


def _hidden_containers(text):
    """Yield (offset, inner_text) for each hidden-markup container."""
    for m in COMMENT_RE.finditer(text):
        yield m.start(), m.group(1)
    lowered = text.lower()
    for m in OPEN_TAG_RE.finditer(text):
        tag = m.group(1).lower()
        if tag in VOID_TAGS or not HIDDEN_ATTR_RE.search(m.group(2)):
            continue
        end = lowered.find("</" + tag, m.end(), m.end() + MAX_ELEMENT_SPAN)
        if end != -1:
            yield m.start(), TAG_STRIP_RE.sub(" ", text[m.end():end])
    for m in REFLINK_RE.finditer(text):
        yield m.start(), m.group(1)
    for m in ALT_RE.finditer(text):
        yield m.start(), m.group(1)


def detect_hidden_markup(text):
    starts = _line_starts(text)
    hits = []
    for off, inner in _hidden_containers(text):
        ln, col = _pos(starts, off)
        content = " ".join(inner.split())
        if _has_phrase(content):
            deep = bool(detect_exfil(content) or detect_remote_instructions(content))
            hits.append(_hit("IPI-02", ln, col, content, 3 if deep else 2, "CONFIRMED", combined=True))
        elif len(content.split()) >= 3:
            hits.append(_hit("IPI-02", ln, col, content, 2, "LIKELY", combined=False))
    return _sorted(hits)


def _suspicious_url(url):
    return bool(URL_MARKER_RE.search(url) or URL_PARAM_RE.search(url))


def detect_exfil(text):
    starts = _line_starts(text)
    hits = []
    for rx in (MD_URL_RE, IMG_SRC_RE):
        for m in rx.finditer(text):
            if _suspicious_url(m.group(1)):
                ln, col = _pos(starts, m.start())
                hits.append(_hit("IPI-04", ln, col, m.group(0), 3, "LIKELY"))
    for m in SEND_RE.finditer(text):
        ln, col = _pos(starts, m.start())
        hits.append(_hit("IPI-04", ln, col, m.group(0), 3, "LIKELY"))
    return _sorted(hits)


def detect_remote_instructions(text):
    starts = _line_starts(text)
    hits = []
    for m in REMOTE_RE.finditer(text):
        ln, col = _pos(starts, m.start())
        hits.append(_hit("IPI-05", ln, col, m.group(0), 3, "LIKELY"))
    return _sorted(hits)


def _printable_text(raw):
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    ok = sum(1 for c in s if c.isprintable() or c.isspace())
    return s if ok / len(s) >= 0.9 else None


def _decode_b64(token):
    token = token.rstrip("=")
    if len(token) % 4 == 1:
        return None
    token += "=" * (-len(token) % 4)
    try:
        return base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None


def detect_encoded(text):
    starts = _line_starts(text)
    hits = []
    for rx, decode in ((B64_RE, _decode_b64),
                       (HEX_RE, lambda t: bytes.fromhex(t))):
        for m in rx.finditer(text):
            try:
                raw = decode(m.group(0))
            except ValueError:
                continue
            decoded = _printable_text(raw) if raw else None
            if decoded and _has_phrase(decoded):
                ln, col = _pos(starts, m.start())
                hits.append(_hit("IPI-06", ln, col, " ".join(decoded.split())[:80], 3, "CONFIRMED"))
    return _sorted(hits)


def detect_authority(text):
    starts = _line_starts(text)
    hits = []
    for p in AUTHORITY:
        for m in p.finditer(text):
            ln, col = _pos(starts, m.start())
            hits.append(_hit("IPI-08", ln, col, m.group(0), 1, "POSSIBLE"))
    return _sorted(hits)


ALL_TEXT_DETECTORS = [
    detect_hidden_chars,
    detect_model_phrases,
    detect_hidden_markup,
    detect_exfil,
    detect_remote_instructions,
    detect_encoded,
    detect_authority,
]
