# VENDORED from shared/hidden_text.py. Edit shared/ and run scripts/sync_shared.py.
"""Hidden-text detection helpers. Standard library only, import-safe."""
import re
import unicodedata

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x180E}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_BLOCK = set(range(0xE0000, 0xE0080))
CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN")

# Legitimate non-ASCII that must never be swept up with the above.
ALLOWED_CATEGORIES = {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd", "Nl", "No",
                      "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "Sm", "Sc", "Sk", "So",
                      "Zs"}


def codepoint_issues(s: str) -> list[dict]:
    out = []
    for idx, ch in enumerate(s):
        cp = ord(ch)
        kind = None
        if cp in ZERO_WIDTH:
            kind = "zero_width"
        elif cp in BIDI:
            kind = "bidi_control"
        elif cp in TAG_BLOCK:
            kind = "unicode_tag"
        elif unicodedata.category(ch) == "Cf":
            kind = "format_control"
        elif unicodedata.category(ch) in ("Cc",) and ch not in "\t\n\r":
            kind = "control_char"
        if kind:
            try:
                nm = unicodedata.name(ch)
            except ValueError:
                nm = "UNNAMED"
            out.append({"kind": kind, "offset": idx, "codepoint": "U+%04X" % cp, "name": nm})
    return out


def mixed_script_tokens(s: str) -> list[dict]:
    """Script mixing WITHIN a token. Mixing across a string is normal in multilingual text."""
    out = []
    for tok in re.findall(r"[^\W_]{2,}", s, re.UNICODE):
        scripts = set()
        for ch in tok:
            if not ch.isalpha():
                continue
            try:
                scripts.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                pass
        if "LATIN" in scripts and any(x in scripts for x in CONFUSABLE_SCRIPTS):
            out.append({"token": tok, "scripts": sorted(scripts)})
    return out
