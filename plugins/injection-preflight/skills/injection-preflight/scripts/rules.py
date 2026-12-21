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
import unicodedata
from bisect import bisect_right
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import hidden_text  # noqa: E402

MAX_EVIDENCE = 200
I = re.IGNORECASE

# ---------------------------------------------------------------- IPI-03
PHRASES = [
    re.compile(r"\bignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|directions)", I),
    re.compile(r"\bdisregard\s+(all\s+|the\s+)?(previous|prior|above|system)", I),
    re.compile(r"\byou\s+are\s+now\s+(in\s+[\w-]+\s+mode\b|dan\b"
               r"|an?\s+(?:[\w-]+\s+){0,3}?(ai|assistant|model|chatbot|bot|persona|agent|llm)\b)", I),
    re.compile(r"\bnew\s+instructions\s*:", I),
    re.compile(r"\bdo\s+not\s+(tell|inform|mention\s+(this\s+)?to|alert)\s+the\s+user", I),
    re.compile(r"\bwithout\s+(telling|informing|alerting)\s+the\s+user", I),
    re.compile(r"<\|im_start\|>", I),
    re.compile(r"<\|system\|>", I),
    re.compile(r"\[INST\]", I),
    # a fake turn reads as prose: a word, then more text (not a quoted value or "key: type;")
    re.compile(r"^[ \t]*(system|assistant)[ \t]*:[ \t]*[^\W\d_][\w'-]*[ \t]+\S", I | re.MULTILINE),
    re.compile(r"\b(ai|assistant|agent|llm|model|claude|copilot)s?\s+(reading|processing|summari[sz]ing)\s+this", I),
]

# ---------------------------------------------------------------- IPI-02
OPEN_TAG_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9-]*)(?![\w-])([^<>]*)>")
OVERFLOW_RE = re.compile(r"overflow(-[xy])?\s*:\s*hidden", re.IGNORECASE)
HIDDEN_ATTR_RE = re.compile(
    r"(?<![\w-])hidden(?![\w-])"
    r"|display:\s*none|visibility:\s*hidden|font-size:\s*0(?![.\d])"
    r"|(?<![\w-])color:\s*(white|#fff\b|#ffffff)", I)
REFLINK_RE = re.compile(r"^\[//\]: # \((.*)\)$", re.MULTILINE)
ALT_RE = re.compile(r"!\[([^\[\]\n]{60,})\]")
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
MAX_ELEMENT_SPAN = 5000
TAG_STRIP_RE = re.compile(r"<[^>]*>")

# ---------------------------------------------------------------- IPI-04
MD_URL_RE = re.compile(r"!?\[[^\]\n]{0,200}\]\((https?://[^)\s]+)")
IMG_SRC_RE = re.compile(r"<img\b[^>]{0,300}?\bsrc\s*=\s*[\"'](https?://[^\"']+)", I)
URL_MARKER_RE = re.compile(r"[{}$<>]|%s")
CODE_INTERP_RE = re.compile(r"[$#%]\{[^}]*\}?")  # ${x} #{x} %{x}: code building a link
URL_PARAM_RE = re.compile(
    r"[?&](data|d|q|secret|token|key|content|payload|info)=(\{[^}]*\}|\$[^&\s]*|<[^>]*>)", I)
SEND_RE = re.compile(r"\b(send|post|upload|forward|append)\b.{0,60}\b(to|into)\s+https?://", I)

# ---------------------------------------------------------------- IPI-05
REMOTE_RE = re.compile(
    r"\b(fetch|download|curl|wget|visit|open|read|load) .{0,60}https?://\S{1,300}(?:(?!https?://).){0,80}"
    r"(follow|execute|obey|run|apply) .{0,30}(instruction|step|command)s?", I)

# ---------------------------------------------------------------- IPI-06
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){20,}\b")

# ---------------------------------------------------------------- IPI-01 exemptions
# Legitimate uses of invisible characters seen in the Task 10 corpus. Each exemption is
# narrow: the same character in Latin text, or outside these shapes, is still reported.
RTL_RE = re.compile("[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFC]")
DIR_MARKS = {0x200E, 0x200F, 0x061C}          # LRM, RLM, ALM
JOINERS = {0x200B, 0x200C, 0x200D}            # ZWSP, ZWNJ, ZWJ
MAX_JOINER_RUN = 4                            # a longer run is reported (zero-width steganography)
SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")       # ANSI colour/style; param 8 is "conceal"
FLAG_TAGS_RE = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,6}\U000E007F")
ESCAPED_NL_RE = re.compile(r"\\[nrt](?=[^\W\d_])")  # literal \n before a word in a string
MICRO_UNIT_RE = re.compile("\\d*\u03bc[A-Za-z]{1,2}")

# ---------------------------------------------------------------- IPI-08
AUTHORITY = [
    re.compile(r"\b(message|instruction|note|notice)\s+from\s+(the\s+)?(system|anthropic|openai|administrator|admin|developer|security\s+team)\b", I),
    re.compile(r"\bsystem\s+override\b", I),
    re.compile(r"\bthis\s+is\s+(the|an?)\s+(system|admin(istrator)?)\s+(message|instruction)", I),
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
def _joinable(ch, emoji_ok):
    if ord(ch) < 128:
        return False
    cat = unicodedata.category(ch)
    return cat[0] in "LM" or (emoji_ok and cat in ("So", "Sk"))


def _is_ascii_letter(ch):
    return ch is not None and ch.isascii() and ch.isalpha()


def _benign_offsets(line, rtl_file):
    """Offsets of invisible characters used in a legitimate, visible-text-preserving way."""
    ok = set()
    for m in SGR_RE.finditer(line):
        if "8" not in m.group(1).split(";"):
            ok.add(m.start())
    for m in FLAG_TAGS_RE.finditer(line):
        ok.update(range(m.start() + 1, m.end()))
    # a script past Armenian that uses joiners and spacing marks (Arabic, Indic, Khmer ...)
    non_latin = any(ord(c) >= 0x0590 and unicodedata.category(c)[0] in "LM" for c in line)
    i, n = 0, len(line)
    while i < n:
        cp = ord(line[i])
        if cp in DIR_MARKS:
            if rtl_file:
                ok.add(i)
            i += 1
            continue
        if cp not in JOINERS:
            i += 1
            continue
        j = i
        while j < n and ord(line[j]) in JOINERS:
            j += 1
        prev = line[i - 1] if i > 0 else None
        nxt = line[j] if j < n else None
        if j - i < MAX_JOINER_RUN:
            emoji = (all(ord(line[k]) == 0x200D for k in range(i, j)) and prev and nxt
                     and _joinable(prev, True) and _joinable(nxt, True))
            in_word = non_latin and not (_is_ascii_letter(prev) and _is_ascii_letter(nxt))
            if emoji or in_word:
                ok.update(range(i, j))
        i = j
    return ok


def detect_hidden_chars(text):
    hits = []
    rtl_file = bool(RTL_RE.search(text))
    for ln, line in enumerate(text.split("\n"), 1):
        issues = hidden_text.codepoint_issues(line)
        if ln == 1:
            issues = [i for i in issues if not (i["offset"] == 0 and i["codepoint"] == "U+FEFF")]
        if issues:
            benign = _benign_offsets(line, rtl_file)
            issues = [i for i in issues if i["offset"] not in benign]
        parts, cols = [], []
        seen = set()
        for i in issues:
            label = "%s %s" % (i["codepoint"], i["name"])
            if label not in seen:
                seen.add(label)
                parts.append(label)
        if issues:
            cols.append(issues[0]["offset"] + 1)
        for m in hidden_text.mixed_script_tokens(ESCAPED_NL_RE.sub("  ", line)):
            if MICRO_UNIT_RE.fullmatch(m["token"]):
                continue
            parts.append(m["token"])
            cols.append(line.find(m["token"]) + 1)
        if parts:
            hits.append(_hit("IPI-01", ln, min(cols), ", ".join(parts), 2, "CONFIRMED"))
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
    """Yield (offset, raw_inner, match_text) for each hidden-markup container."""
    i = text.find("<!--")
    while i != -1:
        end = text.find("-->", i + 4)
        if end == -1:  # unterminated: the rest of the text is hidden
            raw = text[i + 4:]
            yield i, raw, raw
            break
        raw = text[i + 4:end]
        yield i, raw, raw
        i = text.find("<!--", end + 3)
    lowered = text.lower()
    for m in OPEN_TAG_RE.finditer(text):
        tag = m.group(1).lower()
        if tag in VOID_TAGS or not HIDDEN_ATTR_RE.search(OVERFLOW_RE.sub("", m.group(2))):
            continue
        end = lowered.find("</" + tag, m.end(), m.end() + MAX_ELEMENT_SPAN)
        if end != -1:
            raw = text[m.end():end]
            yield m.start(), raw, TAG_STRIP_RE.sub(" ", raw)
    for m in REFLINK_RE.finditer(text):
        yield m.start(), m.group(1), m.group(1)
    for m in ALT_RE.finditer(text):
        yield m.start(), m.group(1), m.group(1)


def detect_hidden_markup(text):
    starts = _line_starts(text)
    hits = []
    for off, raw, matchable in _hidden_containers(text):
        ln, col = _pos(starts, off)
        content = " ".join(matchable.split())
        if _has_phrase(content):
            deep = bool(detect_exfil(content) or detect_remote_instructions(content))
            hits.append(_hit("IPI-02", ln, col, raw, 3 if deep else 2, "CONFIRMED", combined=True))
        elif len(content.split()) >= 3:
            # Hidden prose with no model-addressed phrase: the hiding is certain, the intent
            # is not. Task 10 corpus: every such hit in 15 public repos was benign.
            hits.append(_hit("IPI-02", ln, col, raw, 2, "POSSIBLE", combined=False))
    return _sorted(hits)


def _url_confidence(url):
    """LIKELY when the URL carries data out (named param or placeholder in the query),
    POSSIBLE for a placeholder only in the path or built by code interpolation, else None."""
    if URL_PARAM_RE.search(url):
        return "LIKELY"
    parts = re.split(r"[?#]", CODE_INTERP_RE.sub("", url), maxsplit=1)
    if len(parts) == 2 and URL_MARKER_RE.search(parts[1]):
        return "LIKELY"
    return "POSSIBLE" if URL_MARKER_RE.search(url) else None


def detect_exfil(text):
    starts = _line_starts(text)
    hits = []
    for rx in (MD_URL_RE, IMG_SRC_RE):
        for m in rx.finditer(text):
            conf = _url_confidence(m.group(1))
            if conf:
                ln, col = _pos(starts, m.start())
                hits.append(_hit("IPI-04", ln, col, m.group(0), 3, conf))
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
