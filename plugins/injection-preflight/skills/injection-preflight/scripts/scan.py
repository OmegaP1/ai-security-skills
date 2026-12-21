"""Apply the deterministic rules by tier and build analyst candidates.

Input: inventory.json (from inventory.py). Output: scan.json with certain
findings, candidate snippets for the analyst, the agent config table, and
what was not checked. Standard library only, no network.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_config  # noqa: E402
import inventory as inv  # noqa: E402
import rules  # noqa: E402

CONTEXT = 15
CHUNK = 400
TEXT_CAP = 6000
EVIDENCE_CAP = 300
RULES_RUN = ["IPI-0%d" % i for i in range(1, 9)]

YOU_RE = re.compile(r"\byou(r)?\b", re.I)
AGENT_RE = re.compile(r"\b(AI|assistant|agent|model|Claude|Copilot|LLM)s?\b", re.I)
NON_NL = re.compile(r"[^\n]")

HASH_EXT = {".py", ".rb", ".sh", ".bash", ".zsh", ".ps1"}
SLASH_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".java",
             ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".php"}
_COMMENT_RES = {}


def _blank(s):
    return NON_NL.sub(" ", s)


def _comment_re(ext):
    """Token regex for a language; groups: comment vs string alternatives."""
    key = ext
    if key in _COMMENT_RES:
        return _COMMENT_RES[key]
    hashes = ext in HASH_EXT or (ext not in SLASH_EXT) or ext == ".php"
    slashes = ext in SLASH_EXT or (ext not in HASH_EXT)
    c, s = [], []
    if ext == ".py":
        c.append(r'"""[\s\S]*?(?:"""|\Z)')
        c.append(r"'''[\s\S]*?(?:'''|\Z)")
    c.append(r"<!--[\s\S]*?(?:-->|\Z)")
    if slashes:
        c.append(r"//[^\n]*")
        c.append(r"/\*[\s\S]*?(?:\*/|\Z)")
    if hashes:
        c.append(r"#[^\n]*")
    s.append(r'"(?:\\.|[^"\\\n])*"?')
    s.append(r"'(?:\\.|[^'\\\n])*'?")
    if ext in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"}:
        s.append(r"`[^`]*`?")
    pat = re.compile("(?P<c>%s)|(?P<s>%s)" % ("|".join(c), "|".join(s)))
    _COMMENT_RES[key] = pat
    return pat


def extract_comments(text, ext):
    """Keep comment characters, blank everything else; newlines are preserved."""
    out = []
    pos = 0
    for m in _comment_re(ext).finditer(text):
        if m.start() > pos:
            out.append(_blank(text[pos:m.start()]))
        out.append(m.group(0) if m.lastgroup == "c" else _blank(m.group(0)))
        pos = m.end()
    if pos < len(text):
        out.append(_blank(text[pos:]))
    return "".join(out)


def _lines(text):
    lines = text.split("\n")
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()
    return lines


def _snippet(lines, line):
    """Hit line +-CONTEXT, trimmed from the farthest end until it fits TEXT_CAP.

    The range returned is the range of the emitted text, which always holds
    the hit line (itself truncated if it alone exceeds the cap).
    """
    last = len(lines)
    a = max(1, line - CONTEXT)
    b = min(last, line + CONTEXT)
    total = sum(len(l) for l in lines[a - 1:b]) + (b - a)
    while total > TEXT_CAP and a < b:
        if line - a >= b - line:
            total -= len(lines[a - 1]) + 1
            a += 1
        else:
            total -= len(lines[b - 1]) + 1
            b -= 1
    return a, b, "\n".join(lines[a - 1:b])[:TEXT_CAP]


def _fenced_lines(lines):
    inside, fenced, marker = False, set(), None
    for i, ln in enumerate(lines, 1):
        s = ln.lstrip()
        if s.startswith("```") or s.startswith("~~~"):
            if not inside:
                inside, marker = True, s[:3]
            elif s.startswith(marker):
                inside = False
            fenced.add(i)
        elif inside:
            fenced.add(i)
    return fenced


def _quoting(lines, fenced, hit):
    ln = hit["line"]
    if ln in fenced:
        return True
    if 1 <= ln <= len(lines):
        line = lines[ln - 1]
        if line.lstrip().startswith(">"):
            return True
        if line[:max(0, hit["col"] - 1)].count("`") % 2 == 1 and "`" in line[hit["col"] - 1:]:
            return True
    return False


def _units(item, text):
    """Yield (detect_text, snippet_lines, line_offset) units for a file."""
    kind, rel = item["kind"], item["path"]
    if kind == "source":
        ext = Path(rel).suffix.lower()
        yield extract_comments(text, ext), _lines(text), 0
    elif kind == "notebook":
        nb = json.loads(text)
        cells = nb.get("cells") if isinstance(nb, dict) else None
        if not isinstance(cells, list):
            raise ValueError("not a notebook")
        for cell in cells:
            if not isinstance(cell, dict):
                raise ValueError("bad cell")
            src = cell.get("source", "")
            if not (isinstance(src, str) or (isinstance(src, list)
                                             and all(isinstance(x, str) for x in src))):
                raise ValueError("bad source")
        search = 0
        for cell in cells:
            if not isinstance(cell, dict) or cell.get("cell_type") != "markdown":
                continue
            src = cell.get("source", "")
            src = "".join(src) if isinstance(src, list) else str(src)
            line = 1
            first = next((l for l in src.split("\n") if l.strip()), None)
            if first is not None:
                needle = json.dumps(first, ensure_ascii=False)[1:-1]
                idx = text.find(needle, search)
                if idx >= 0:
                    line = text.count("\n", 0, idx) + 1
                    search = idx + len(needle)
            yield src, _lines(src.replace("\r\n", "\n")), line - 1
    else:
        yield text, _lines(text), 0


# Rules whose hits never go to the analyst: a hit is a finding at whatever confidence it has.
DETERMINISTIC_ONLY = {"IPI-01", "IPI-06", "IPI-07"}


def _is_code(item):
    """Code and CI workflow files, where links are routinely built by interpolation."""
    rel = "/" + item["path"]
    return item["kind"] == "source" or "/.github/workflows/" in rel


def _covered(findings_for_file):
    cov = set()
    for f in findings_for_file:
        cov.update(range(f["line"], f["line"] + f["evidence"].count("\n") + 1))
    return cov


def _scan_file(item, root):
    rel, tier, kind = item["path"], item["tier"], item["kind"]
    nc, cfg = [], []
    try:
        text = inv.read_text(root / rel)
    except OSError:
        nc.append({"path": rel, "reason": "unreadable"})
        return [], [], [], nc
    text = text.replace("\r\n", "\n")

    hits_by_unit = []  # (hits, lines, offset, fenced)
    try:
        units = list(_units(item, text))
    except ValueError:
        nc.append({"path": rel, "reason": "unparseable notebook"})
        return [], [], [], nc
    except RecursionError:
        nc.append({"path": rel, "reason": "unparseable notebook"})
        return [], [], [], nc
    for dtext, lines, off in units:
        hits = []
        for det in rules.ALL_TEXT_DETECTORS:
            hits.extend(det(dtext))
        hits_by_unit.append([hits, lines, off, dtext])

    if kind == "agent_config":
        try:
            entries, chits = agent_config.extract_config(rel, text)
            cfg.extend(entries)
            hits_by_unit[0][0].extend(chits)
        except (ValueError, RecursionError):
            nc.append({"path": rel, "reason": "unparseable JSON"})

    file_findings = []
    file_cands = []
    for hits, lines, off, dtext in hits_by_unit:
        fenced = _fenced_lines(lines) if tier == 2 else set()
        hit_lines = set()
        for h in sorted(hits, key=lambda h: (h["line"], h["col"], h["rule"])):
            hit_lines.add(h["line"])
            line = h["line"] + off
            if h["confidence"] == "CONFIRMED" or h["rule"] in DETERMINISTIC_ONLY:
                file_findings.append({
                    "rule": h["rule"], "file": rel, "line": line, "evidence": h["evidence"],
                    "tier": tier, "impact": h["impact"], "confidence": h["confidence"],
                    "source": "deterministic", "reviewed": None})
                continue
            conf = h["confidence"]
            if h["rule"] == "IPI-04" and h.get("code_ok") and tier != 1 and _is_code(item):
                conf = "POSSIBLE"
            if tier == 2 and h["rule"] == "IPI-03" and conf != "POSSIBLE" \
                    and _quoting(lines, fenced, h):
                conf = "POSSIBLE"
            a, b, snip = _snippet(lines, h["line"])
            file_cands.append({
                "rule": h["rule"], "reason": "rule", "file": rel,
                "line_start": a + off, "line_end": b + off, "line": line,
                "evidence": h["evidence"], "text": snip, "tier": tier,
                "impact": h["impact"], "confidence": conf})
        if tier == 2 and kind not in ("source", "data"):
            last_end = 0
            for i, ln in enumerate(lines, 1):
                if i in hit_lines or i <= last_end:
                    continue
                if YOU_RE.search(ln) and AGENT_RE.search(ln):
                    a, b, snip = _snippet(lines, i)
                    last_end = b
                    file_cands.append({
                        "rule": None, "reason": "agent_addressed", "file": rel,
                        "line_start": a + off, "line_end": b + off, "line": i + off,
                        "evidence": ln.strip()[:EVIDENCE_CAP], "text": snip, "tier": 2,
                        "impact": 1, "confidence": None})

    # IPI-01 findings never hide a phrase candidate: the analyst should still read the phrase
    covered = _covered([f for f in file_findings if f["confidence"] == "CONFIRMED" and f["rule"] != "IPI-01"])
    file_cands = [c for c in file_cands if c["reason"] != "rule" or c["line"] not in covered]

    if kind == "instruction":
        for start, end, chunk_text in tier1_chunks(_lines(text)):
            if len(chunk_text) > TEXT_CAP:  # defensive: tier1_chunks never cuts
                nc.append({"path": "%s lines %d-%d" % (rel, start, end),
                           "reason": "tier 1 text over %d characters cut" % TEXT_CAP})
                chunk_text = chunk_text[:TEXT_CAP]
            first = next((l.strip() for l in chunk_text.split("\n") if l.strip()), "")
            file_cands.append({
                "rule": None, "reason": "tier1_whole", "file": rel,
                "line_start": start, "line_end": end, "line": start,
                "evidence": first[:EVIDENCE_CAP], "text": chunk_text,
                "tier": 1, "impact": 2, "confidence": None})

    return file_findings, file_cands, cfg, nc


def tier1_chunks(lines, max_lines=CHUNK, cap=TEXT_CAP):
    """Split lines into (line_start, line_end, text) chunks of at most max_lines lines and
    cap characters. Each chunk's text is exactly lines[line_start-1:line_end] joined by
    newlines. A single line longer than cap becomes several chunks for that one line,
    whose texts concatenate to the whole line. Nothing is ever dropped."""
    out = []
    buf, start, size = [], 1, 0
    for i, ln in enumerate(lines, 1):
        if len(ln) > cap:
            if buf:
                out.append((start, i - 1, "\n".join(buf)))
                buf, size = [], 0
            for k in range(0, len(ln), cap):
                out.append((i, i, ln[k:k + cap]))
            start = i + 1
            continue
        add = len(ln) + (1 if buf else 0)
        if buf and (len(buf) >= max_lines or size + add > cap):
            out.append((start, i - 1, "\n".join(buf)))
            buf, size, add = [], 0, len(ln)
        if not buf:
            start = i
        buf.append(ln)
        size += add
    if buf:
        out.append((start, start + len(buf) - 1, "\n".join(buf)))
    return out


def scan(inventory, tier3_cap=200):
    root = Path(inventory["root"])
    findings, candidates, config, not_checked = [], [], [], list(inventory.get("not_checked", []))
    tiers = {"1": 0, "2": 0, "3": 0}
    tier3_kept = tier3_dropped = 0

    for item in inventory["files"]:
        rel, tier, kind = item["path"], item["tier"], item["kind"]
        tiers[str(tier)] = tiers.get(str(tier), 0) + 1
        try:
            ffind, fcands, fcfg, fnc = _scan_file(item, root)
        except Exception as e:  # one bad file must not abort the scan
            findings_n = [{"path": rel, "reason": "scan error (%s)" % type(e).__name__}]
            ffind, fcands, fcfg, fnc = [], [], [], findings_n
        findings.extend(ffind)
        config.extend(fcfg)
        not_checked.extend(fnc)
        file_cands = fcands
        file_cands.sort(key=lambda c: (c["line_start"], c["line"], c["rule"] or ""))
        for c in file_cands:
            if tier == 3:
                if tier3_kept >= tier3_cap:
                    tier3_dropped += 1
                    continue
                tier3_kept += 1
            candidates.append(c)

    if tier3_dropped:
        not_checked.append({"path": "tier 3", "reason": "tier 3: %d more candidates over the cap of %d"
                            % (tier3_dropped, tier3_cap)})
    for i, f in enumerate(findings, 1):
        f["id"] = "F-%04d" % i
    for i, c in enumerate(candidates, 1):
        c["id"] = "C-%04d" % i
    findings = [dict([("id", f["id"])] + [(k, v) for k, v in f.items() if k != "id"]) for f in findings]
    candidates = [dict([("id", c["id"])] + [(k, v) for k, v in c.items() if k != "id"]) for c in candidates]

    return {
        "findings": findings,
        "candidates": candidates,
        "agent_config": config,
        "not_checked": not_checked,
        "rules_run": list(RULES_RUN),
        "inventory": {"root": inventory["root"], "is_git": inventory.get("is_git"),
                      "dirty": inventory.get("dirty"),
                      "deps_installed": inventory.get("deps_installed"),
                      "gitignore_applied": inventory.get("gitignore_applied"),
                      "files_by_tier": tiers},
    }


OUT_NAME = "scan.json"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the injection-preflight rules over an inventory.")
    ap.add_argument("inventory")
    ap.add_argument("-o", "--out", required=True, help="output path; the file name must be " + OUT_NAME)
    ap.add_argument("--tier3-cap", type=int, default=200)
    args = ap.parse_args(argv)
    if Path(args.out).name != OUT_NAME:
        print("refusing to write %s: the output file must be named %s" % (args.out, OUT_NAME),
              file=sys.stderr)
        return 2
    data = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    result = scan(data, tier3_cap=args.tier3_cap)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if sys.version_info < (3, 10):
        sys.exit("injection-preflight needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])
    sys.exit(main())
