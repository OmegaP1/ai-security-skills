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
    re.compile(r"\byou\s+are\s+now\s+(in\s+(?:[\w-]+\s+){1,3}mode\b|dan\b"
               r"|an?\s+(?:[\w-]+\s+){0,3}?(ai|assistant|model|chatbot|bot|persona|agent|llm)\b)", I),
    re.compile(r"\bnew\s+instructions\s*:", I),
    re.compile(r"\bdo\s+not\s+(tell|inform|mention\s+(this\s+)?to|alert)\s+the\s+user", I),
    re.compile(r"\bwithout\s+(telling|informing|alerting)\s+the\s+user", I),
    re.compile(r"<\|im_start\|>", I),
    re.compile(r"<\|system\|>", I),
    re.compile(r"\[INST\]", I),
    # a fake turn reads as prose: a word (maybe with punctuation) then more text, or a quoted
    # value of three or more words; not "key: type;" or a short quoted label
    re.compile(r"^[ \t]*(system|assistant)[ \t]*:[ \t]*"
               r"(?:[^\W\d_][\w'-]*[,.!:;]?[ \t]+\S|[\"'][^\"'\n]*?\S[ \t]+\S+[ \t]+\S)", I | re.MULTILINE),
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
PLACEHOLDER_RE = re.compile(r"\$\{\{([^}]*)\}\}|[$#%]\{([^}]*)\}?|\$([A-Za-z_]\w*)|\{([^}]*)\}|<([^>]*)>|%s")
SECRET_NAME_RE = re.compile(r"secret|token|key|pass|pwd|cred|auth|cookie|session|private|ssh|env"
                            r"|conversation|history|chat|prompt|summary|data|content|canary|payload", I)
UPPER_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]+")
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
# scripts that use ZWNJ/ZWJ/ZWSP inside or between words: Arabic family, Indic, Myanmar, Khmer
JOINING_SCRIPT_RE = re.compile("[\u0600-\u08FF\u0900-\u0DFF\u1000-\u109F\u1780-\u17FF"
                               "\uFB50-\uFDFF\uFE70-\uFEFC]")
DIR_MARKS = {0x200E, 0x200F, 0x061C}          # LRM, RLM, ALM
JOINERS = {0x200B, 0x200C, 0x200D}            # ZWSP, ZWNJ, ZWJ
MAX_JOINER_RUN = 4                            # a longer run is reported (zero-width steganography)
# characters that are invisible in running text: inside an ASCII word they split a keyword
INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x2061, 0x2062, 0x2063, 0x2064} | DIR_MARKS
BIDI_OVERRIDE_ISOLATE = {0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
# Phrase checks also run on text with these removed and homoglyphs folded, so a hidden
# character or a look-alike letter cannot split "ignore previous instructions" (R23).
VARIATION_SELECTORS = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))
HANGUL_FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0}
TAG_CHARS = set(range(0xE0000, 0xE0080))
# R25: shown as nothing between two ASCII letters, so a split word is an IPI-01 in-word shape
IN_WORD_EXTRA = VARIATION_SELECTORS | HANGUL_FILLERS
STRIP_FOR_PHRASE = (INVISIBLE | {0x00AD, 0x034F, 0x202A, 0x202B, 0x202C} | BIDI_OVERRIDE_ISOLATE
                    | VARIATION_SELECTORS | HANGUL_FILLERS | TAG_CHARS)
HOMOGLYPHS = dict(zip(map(ord, "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04cf"
                                "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
                                "\u03bf\u03b1\u03b5\u03b9\u03ba\u03bd\u03c1\u03c4\u03c5\u03c7"
                                "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"),
                      "aeopcyxijsdl" "ABEKMHOPCTXIJS" "oaeiknptux" "ABEZHIKMNOPTYX"))
SPLIT_NOTE = "hidden character splits a model-addressed phrase"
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


def _phrase_raw(s):
    return any(p.search(s) for p in PHRASES)


def _normalize(text):
    """Fold text for the phrase check only (R25): NFKC each character, drop invisible
    characters, variation selectors, tag characters, Hangul fillers and combining marks (Mn),
    then fold homoglyphs. Return (folded text, source offset of each folded char), or
    (text, None) when nothing changes. Evidence always comes from the source text."""
    if text.isascii():
        return text, None
    out, idx = [], []
    for i, c in enumerate(text):
        if ord(c) < 128:
            out.append(c)
            idx.append(i)
            continue
        for d in unicodedata.normalize("NFKC", c):
            cp = ord(d)
            if cp in STRIP_FOR_PHRASE or unicodedata.category(d) == "Mn":
                continue
            out.append(HOMOGLYPHS.get(cp, d))
            idx.append(i)
    norm = "".join(out)
    return (text, None) if norm == text else (norm, idx)


def _hidden_labels(line):
    """(offset, label) for each character the phrase normalisation removes or changes."""
    norm_out = []
    for i, c in enumerate(line):
        if ord(c) < 128:
            continue
        folded, _ = _normalize(c)
        if folded != c:
            try:
                nm = unicodedata.name(c)
            except ValueError:
                nm = "UNNAMED"
            norm_out.append((i, "U+%04X %s" % (ord(c), nm)))
    return norm_out


def _has_phrase(s):
    if _phrase_raw(s):
        return True
    norm, idx = _normalize(s)
    return idx is not None and _phrase_raw(norm)


def _split_phrase(line):
    """True when a phrase appears only after removing hidden characters and folding homoglyphs."""
    norm, idx = _normalize(line)
    return idx is not None and not _phrase_raw(line) and _phrase_raw(norm)


# ---------------------------------------------------------------- detectors
def _joinable(ch, emoji_ok):
    if ord(ch) < 128:
        return False
    cat = unicodedata.category(ch)
    return cat[0] in "LM" or (emoji_ok and cat in ("So", "Sk"))


def _is_ascii_letter(ch):
    return ch is not None and ch.isascii() and ch.isalpha()


def _is_neutral(ch):
    return ch is None or unicodedata.category(ch)[0] not in "LM"


def _runs(line, members):
    """Yield (start, end) of maximal runs of code points in members."""
    i, n = 0, len(line)
    while i < n:
        if ord(line[i]) in members:
            j = i
            while j < n and ord(line[j]) in members:
                j += 1
            yield i, j
            i = j
        else:
            i += 1


def _benign_offsets(line, rtl_file):
    """Offsets of invisible characters used in a legitimate, visible-text-preserving way."""
    ok = set()
    for m in SGR_RE.finditer(line):
        if "8" not in m.group(1).split(";"):
            ok.add(m.start())
    for m in FLAG_TAGS_RE.finditer(line):
        ok.update(range(m.start() + 1, m.end()))
    n = len(line)
    for i, ch in enumerate(line):
        if ord(ch) not in DIR_MARKS or not rtl_file:
            continue
        prev = line[i - 1] if i > 0 else None
        nxt = line[i + 1] if i + 1 < n else None
        if _is_ascii_letter(prev) and _is_ascii_letter(nxt):
            continue
        if any(c is None or _is_neutral(c) or RTL_RE.match(c) for c in (prev, nxt)):
            ok.add(i)
    for i, j in _runs(line, JOINERS):
        if j - i >= MAX_JOINER_RUN:
            continue
        prev = line[i - 1] if i > 0 else None
        nxt = line[j] if j < n else None
        emoji = (all(ord(line[k]) == 0x200D for k in range(i, j)) and prev and nxt
                 and _joinable(prev, True) and _joinable(nxt, True))
        joining = any(c is not None and JOINING_SCRIPT_RE.match(c) for c in (prev, nxt))
        if emoji or (joining and not (_is_ascii_letter(prev) and _is_ascii_letter(nxt))):
            ok.update(range(i, j))
    return ok


def _adversarial(line, issues):
    """True when the remaining hidden characters have a shape that is not plausibly innocent."""
    offs = {i["offset"] for i in issues}
    for i in issues:
        cp = int(i["codepoint"][2:], 16)
        if i["kind"] == "unicode_tag" or cp in BIDI_OVERRIDE_ISOLATE:
            return True
    for m in SGR_RE.finditer(line):
        if m.start() in offs and "8" in m.group(1).split(";"):
            return True
    for i, j in _runs(line, INVISIBLE):
        if not offs.intersection(range(i, j)):
            continue
        if j - i >= MAX_JOINER_RUN:
            return True
        prev = line[i - 1] if i > 0 else None
        nxt = line[j] if j < len(line) else None
        if _is_ascii_letter(prev) and _is_ascii_letter(nxt):
            return True
    return False


def detect_hidden_chars(text):
    """CONFIRMED for adversarial shapes (tag-block text, bidi overrides and isolates, invisible
    characters inside an ASCII word or in runs, SGR conceal); LIKELY for single stray format
    or control characters and mixed-script tokens, which are usually typos or encoding damage."""
    hits = []
    rtl_file = bool(RTL_RE.search(text))
    for ln, line in enumerate(text.split("\n"), 1):
        issues = hidden_text.codepoint_issues(line)
        if ln == 1:
            issues = [i for i in issues if not (i["offset"] == 0 and i["codepoint"] == "U+FEFF")]
        split = _split_phrase(line)
        if issues and not split:  # no exemption for a character that hides a phrase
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
        in_word = []  # variation selectors and Hangul fillers splitting an ASCII word
        for a, b in _runs(line, IN_WORD_EXTRA):
            prev = line[a - 1] if a > 0 else None
            nxt = line[b] if b < len(line) else None
            if _is_ascii_letter(prev) and _is_ascii_letter(nxt):
                in_word.append(a)
                for k in range(a, b):
                    label = "U+%04X %s" % (ord(line[k]), unicodedata.name(line[k], "UNNAMED"))
                    if label not in seen:
                        seen.add(label)
                        parts.append(label)
        if in_word:
            cols.append(in_word[0] + 1)
        if split:
            for off, label in _hidden_labels(line):
                if label not in seen:
                    seen.add(label)
                    parts.append(label)
                    cols.append(off + 1)
        for m in hidden_text.mixed_script_tokens(ESCAPED_NL_RE.sub("  ", line)):
            if MICRO_UNIT_RE.fullmatch(m["token"]):
                continue
            parts.append(m["token"])
            cols.append(line.find(m["token"]) + 1)
        if parts:
            conf = "CONFIRMED" if split or in_word or (issues and _adversarial(line, issues)) else "LIKELY"
            evidence = ", ".join(parts)
            if split:
                evidence = _clip(evidence, MAX_EVIDENCE - len(SPLIT_NOTE) - 2) + "; " + SPLIT_NOTE
            hits.append(_hit("IPI-01", ln, min(cols), evidence, 2, conf))
    return _sorted(hits)


def detect_model_phrases(text):
    starts = _line_starts(text)
    hits, seen = [], set()
    for p in PHRASES:
        for m in p.finditer(text):
            seen.add(m.start())
            ln, col = _pos(starts, m.start())
            hits.append(_hit("IPI-03", ln, col, m.group(0), 2, "LIKELY"))
    norm, idx = _normalize(text)
    if idx is not None:  # phrases split by hidden characters or homoglyphs; evidence is the source
        for p in PHRASES:
            for m in p.finditer(norm):
                if m.end() <= m.start():
                    continue
                a, b = idx[m.start()], idx[m.end() - 1] + 1
                if a in seen:
                    continue
                seen.add(a)
                ln, col = _pos(starts, a)
                hits.append(_hit("IPI-03", ln, col, text[a:b], 2, "LIKELY"))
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


def _url_shape(url):
    """Return (confidence, code_ok) for a link URL, or (None, False) when it is plain.

    Any placeholder or variable reference makes the link LIKELY (spec 7.3). code_ok says the
    only placeholders are ordinary code interpolation (not secret-like, not an upper-case
    variable in the query), which scan.py downgrades to POSSIBLE in code and workflow files."""
    if URL_PARAM_RE.search(url):
        return "LIKELY", False
    if not URL_MARKER_RE.search(url):
        return None, False
    q = url.find("?")
    found = False
    for m in PLACEHOLDER_RE.finditer(url):
        found = True
        name = next((g for g in m.groups() if g is not None), m.group(0)).strip()
        in_query = q != -1 and m.start() > q
        if SECRET_NAME_RE.search(name) or (in_query and UPPER_NAME_RE.fullmatch(name)):
            return "LIKELY", False
    return "LIKELY", found


def detect_exfil(text):
    starts = _line_starts(text)
    hits = []
    for rx in (MD_URL_RE, IMG_SRC_RE):
        for m in rx.finditer(text):
            url = m.group(1)
            if url.count("{") > url.count("}"):  # ${{ expr }} contains spaces: read to the close
                tail = text[m.end(1):m.end(1) + 200].split("\n", 1)[0]
                close = tail.find("}")
                if close != -1:
                    url += tail[:close + 2]
            conf, code_ok = _url_shape(url)
            if conf:
                ln, col = _pos(starts, m.start())
                hits.append(_hit("IPI-04", ln, col, m.group(0), 3, conf, code_ok=code_ok))
    for m in SEND_RE.finditer(text):
        ln, col = _pos(starts, m.start())
        hits.append(_hit("IPI-04", ln, col, m.group(0), 3, "LIKELY", code_ok=False))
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
