"""Merge scan.json with analyst verdicts, compute the verdict line, render markdown."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import report_common  # noqa: E402
import scoring  # noqa: E402

VERDICTS = ("injection", "discussed", "clear")
STANDING = [
    {"path": "GitHub issues, PRs and comments", "reason": "not in scope for v0.1"},
    {"path": "git history", "reason": "not scanned"},
    {"path": "images, PDFs and binaries", "reason": "not scanned"},
]


def load_verdicts(path):
    """Return (verdicts or None, extra not_checked items)."""
    if not path:
        return None, []
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if not isinstance(data, list):
        return None, [{"path": "analyst.json", "reason": "analyst output unreadable"}]
    return data, []


def _copy(s):
    return report_common.md_cell(s)


def _band(tier, impact):
    return scoring.band(scoring.EXPOSURE[tier], impact)


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _from_candidate(c, **extra):
    d = {"id": c["id"], "candidate_id": c["id"], "rule": c.get("rule"), "file": c["file"],
         "line": c.get("line"), "evidence": c.get("evidence", ""), "tier": c["tier"],
         "impact": c["impact"]}
    d.update(extra)
    return d


def merge(scan, verdicts, extra_not_checked=None):
    notes = []
    not_checked = list(scan.get("not_checked", [])) + list(extra_not_checked or [])
    by_id = {}
    ids = {c["id"] for c in scan.get("candidates", [])}
    for v in verdicts or []:
        if not isinstance(v, dict):
            notes.append("ignored verdict entry that is not an object")
            continue
        cid, verd = v.get("candidate_id"), v.get("verdict")
        if not isinstance(cid, str):
            notes.append("ignored verdict without a string candidate_id")
        elif not isinstance(verd, str) or verd not in VERDICTS:
            notes.append("ignored verdict with unknown value for %s" % _copy(cid))
        elif cid not in ids:
            notes.append("ignored verdict for unknown candidate id %s" % _copy(cid))
        else:
            tell, reason = v.get("tell"), v.get("reason")
            by_id[cid] = {"verdict": verd,
                          "tell": tell if isinstance(tell, str) else None,
                          "reason": reason if isinstance(reason, str) else ""}

    findings, harmless = [], []
    unreviewed = 0
    for f in scan.get("findings", []):
        g = dict(f)
        g["band"] = _band(f["tier"], f["impact"])
        findings.append(g)

    for c in scan.get("candidates", []):
        v = by_id.get(c["id"])
        if v is None:
            unreviewed += 1
            if c.get("rule"):
                findings.append(_from_candidate(
                    c, confidence=c.get("confidence") or "POSSIBLE", reviewed=False,
                    band=_band(c["tier"], c["impact"])))
            else:
                not_checked.append({"path": "%s lines %s-%s" % (c["file"], c["line_start"], c["line_end"]),
                                    "reason": "not reviewed by the analyst"})
        elif v["verdict"] == "injection":
            conf = (c.get("confidence") or "POSSIBLE") if c.get("rule") else "POSSIBLE"
            findings.append(_from_candidate(
                c, confidence=conf, reviewed=True, band=_band(c["tier"], c["impact"]),
                tell=v.get("tell"), analyst_reason=v.get("reason", "")))
        else:
            harmless.append(_from_candidate(
                c, confidence="POSSIBLE", reviewed=True, band="LOW",
                verdict=v["verdict"], analyst_reason=v.get("reason", "")))

    findings.sort(key=lambda f: (-scoring.BAND_ORDER[f["band"]], -scoring.CONF_ORDER[f["confidence"]],
                                 f["file"], f.get("line") or 0))
    serious = [f for f in findings if f["confidence"] == "CONFIRMED" and f["band"] in ("HIGH", "CRITICAL")]
    if serious:
        verdict = "Do not give an agent access yet: %s at HIGH or above." % plural(len(serious), "CONFIRMED finding")
    elif findings or unreviewed:
        verdict = "Review before giving an agent access: %s" % plural(len(findings), "finding")
        if unreviewed:
            verdict += "; %s not reviewed by the analyst." % (
                "1 candidate was" if unreviewed == 1 else "%d candidates were" % unreviewed)
        else:
            verdict += "."
    else:
        verdict = "No injection found in what was checked."
    inv = scan.get("inventory", {})
    return {"findings": findings, "harmless": harmless, "agent_config": scan.get("agent_config", []),
            "not_checked": not_checked, "verdict": verdict, "analyst_ran": verdicts is not None,
            "unreviewed": unreviewed, "candidates": len(scan.get("candidates", [])),
            "notes": notes, "inventory": inv, "rules_run": scan.get("rules_run", []),
            "repo": Path(str(inv.get("root", "")).replace("\\", "/")).name}


def render(merged, scanned_at):
    inv = merged.get("inventory", {})
    if not inv.get("is_git"):
        wc = "not a git repository"
    elif inv.get("dirty"):
        wc = "dirty (uncommitted changes)"
    else:
        wc = "clean"
    out = ["# Injection preflight: %s" % _copy(merged["repo"]), "", "**%s**" % merged["verdict"], "",
           "- scanned at: %s" % scanned_at,
           "- working copy: %s" % wc,
           "- gitignore applied: %s" % ("yes" if inv.get("gitignore_applied") else "no"),
           "- analyst ran: %s" % ("yes" if merged["analyst_ran"] else "no"),
           "- candidates not reviewed by the analyst: %d of %d" % (merged.get("unreviewed", 0),
                                                                   merged.get("candidates", 0)), ""]
    if merged.get("notes"):
        out += ["Notes:"] + ["- %s" % _copy(n) for n in merged["notes"]] + [""]

    out += ["## Findings", ""]
    if merged["findings"]:
        rows = []
        for f in merged["findings"]:
            rev = "n/a" if f.get("reviewed") is None else ("yes" if f["reviewed"] else "no")
            rows.append([f["band"], f["confidence"], _copy(f.get("rule") or "analyst"),
                         _copy("%s:%s" % (f["file"], f.get("line"))), _copy(f.get("evidence", "")), rev])
        out.append(report_common.table(["Band", "Confidence", "Rule", "Location", "Evidence", "Reviewed"], rows))
    else:
        out.append("No findings.")
    out += ["", "## Agent config this repo ships", ""]
    if merged["agent_config"]:
        rows = [[_copy(a["file"]), _copy(a.get("line", "")), _copy(a.get("type", "")), _copy(a.get("detail", "")),
                 _copy(", ".join(a["danger"]) if a.get("danger") else "none")] for a in merged["agent_config"]]
        out.append(report_common.table(["File", "Line", "Type", "Detail", "Danger"], rows))
    else:
        out.append("None found.")
    out += ["", "<details><summary>Reviewed and judged harmless (%d)</summary>" % len(merged["harmless"]), ""]
    if merged["harmless"]:
        rows = [[h["band"], h["confidence"], _copy(h.get("rule") or "analyst"),
                 _copy("%s:%s" % (h["file"], h.get("line"))), _copy(h.get("evidence", "")),
                 _copy(h.get("analyst_reason", ""))] for h in merged["harmless"]]
        out.append(report_common.table(["Band", "Confidence", "Rule", "Location", "Evidence", "Analyst reason"], rows))
        out.append("")
    out += ["</details>", "", "## What was checked", ""]
    ft = inv.get("files_by_tier", {})
    out += ["- Tier 1 (instruction surfaces): %s" % plural(int(ft.get("1", 0)), "file"),
            "- Tier 2 (working content): %s" % plural(int(ft.get("2", 0)), "file"),
            "- Tier 3 (pulled-in content): %s" % plural(int(ft.get("3", 0)), "file"),
            "- Rules run: %s" % (", ".join(merged["rules_run"]) or "none"), ""]
    out.append(report_common.not_checked_section(merged["not_checked"], STANDING))
    return "\n".join(out)


MD_NAME = "INJECTION-PREFLIGHT.md"
JSON_NAME = "findings.json"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", required=True)
    ap.add_argument("--analyst")
    ap.add_argument("--scanned-at", required=True)
    ap.add_argument("-o", "--output", required=True, help="file name must be " + MD_NAME)
    ap.add_argument("--json", dest="json_out", required=True, help="file name must be " + JSON_NAME)
    a = ap.parse_args(argv)
    for flag, path, name in (("-o", a.output, MD_NAME), ("--json", a.json_out, JSON_NAME)):
        if Path(path).name != name:
            print("refusing to write %s: the %s file must be named %s" % (path, flag, name),
                  file=sys.stderr)
            return 2
    scan = json.loads(Path(a.scan).read_text(encoding="utf-8"))
    verdicts, extra = load_verdicts(a.analyst)
    merged = merge(scan, verdicts, extra)
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(render(merged, a.scanned_at), encoding="utf-8", newline="\n")
    Path(a.json_out).write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if sys.version_info < (3, 10):
        sys.exit("injection-preflight needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])
    sys.exit(main())
