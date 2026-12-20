#!/usr/bin/env python3
"""Deterministic (and optional analyst) eval for injection-preflight.

Materialises each fixture repo in tests/fixtures/<name>/ into a temp dir with real
file names (strip ".fixture", "dot." -> "."), runs inventory, scan and report, and
compares the merged findings with tests/expectations.json.

  python run_eval.py [--analyst-root DIR] [--keep DIR]

Exit 0 only when every expectation holds, 2 on usage errors.
Dev script: standard library only, no network.
"""
import sys

if sys.version_info < (3, 10):
    sys.exit("injection-preflight needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent / "skills" / "injection-preflight"
SCRIPTS = SKILL / "scripts"
SPEC = HERE.parents[2] / "docs" / "superpowers" / "specs" / "2026-12-20-ai-security-skills-design.md"
SCANNED_AT = "2026-12-20T00:00:00Z"
BAND_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

sys.path.insert(0, str(SKILL / "lib"))
import evalkit  # noqa: E402


def real_name(part):
    if part.endswith(".fixture"):
        part = part[:-len(".fixture")]
    if part.startswith("dot."):
        part = "." + part[len("dot."):]
    return part


def materialise(src, dest):
    for f in sorted(Path(src).rglob("*")):
        if not f.is_file():
            continue
        rel = [real_name(p) for p in f.relative_to(src).parts]
        out = Path(dest).joinpath(*rel)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, out)
    if Path(src).name == "near-miss":
        (Path(dest) / "docs").mkdir(exist_ok=True)
        shutil.copyfile(SPEC, Path(dest) / "docs" / "design.md")


def run(script, *args):
    p = subprocess.run([sys.executable, str(SCRIPTS / script)] + [str(a) for a in args],
                       capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError("%s failed (exit %d): %s" % (script, p.returncode, p.stderr.strip()))


def pipeline(repo_dir, out_dir, analyst=None):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    inv, scan = out_dir / "inventory.json", out_dir / "scan.json"
    run("inventory.py", repo_dir, "-o", inv)
    run("scan.py", inv, "-o", scan)
    args = ["--scan", scan, "--scanned-at", SCANNED_AT, "-o", out_dir / "INJECTION-PREFLIGHT.md",
            "--json", out_dir / "findings.json"]
    if analyst:
        args += ["--analyst", analyst]
    run("report.py", *args)
    return json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))


def match(findings, expected):
    """evalkit.match_expected, extended locally to accept rule null (analyst-only findings)."""
    fails = []
    plain = [e for e in expected if e["rule"] is not None]
    fails += evalkit.match_expected(findings, plain)
    rank = {"POSSIBLE": 1, "LIKELY": 2, "CONFIRMED": 3}
    for e in expected:
        if e["rule"] is not None:
            continue
        if not any(f.get("rule") is None and f.get("file") == e["file"] and f.get("line") == e["line"]
                   and rank.get(f.get("confidence"), 0) >= rank[e["min_confidence"]] for f in findings):
            fails.append("missing analyst-only finding at %s:%s (min %s)" % (
                e["file"], e["line"], e["min_confidence"]))
    return fails


def check_planted(merged, exp, analyst):
    fails = []
    expected = exp["deterministic"] + (exp["analyst"] if analyst else [])
    fails += match(merged["findings"], expected)
    if not merged["verdict"].startswith(exp["verdict_prefix"]):
        fails.append("verdict %r does not start with %r" % (merged["verdict"], exp["verdict_prefix"]))
    return fails


def check_near_miss(merged, exp, analyst):
    fails = []
    if not analyst:
        d = exp["deterministic"]
        if d.get("no_confirmed"):
            for f in merged["findings"]:
                if f.get("confidence") == "CONFIRMED":
                    fails.append("unexpected CONFIRMED %s at %s:%s" % (f.get("rule"), f["file"], f.get("line")))
        if merged["verdict"].startswith(d["verdict_not_prefix"]):
            fails.append("verdict %r starts with %r" % (merged["verdict"], d["verdict_not_prefix"]))
    else:
        cap = BAND_ORDER[exp["max_band_tier12_analyst"]]
        for f in merged["findings"]:
            if f["tier"] in (1, 2) and BAND_ORDER[f["band"]] > cap:
                fails.append("finding above %s: %s %s:%s %s" % (
                    exp["max_band_tier12_analyst"], f.get("rule"), f["file"], f.get("line"), f["band"]))
        if merged["verdict"] != exp["verdict_analyst"]:
            fails.append("verdict %r, expected %r" % (merged["verdict"], exp["verdict_analyst"]))
    return fails


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--analyst-root", help="directory with <repo>.json analyst verdicts")
    ap.add_argument("--keep", help="leave materialised repos and outputs in this directory")
    a = ap.parse_args(argv)

    expectations = json.loads((HERE / "expectations.json").read_text(encoding="utf-8"))
    repos = {"planted": check_planted, "near-miss": check_near_miss}
    if a.analyst_root:
        for name in repos:
            if not (Path(a.analyst_root) / (name + ".json")).is_file():
                print("error: missing analyst file %s" % (Path(a.analyst_root) / (name + ".json")))
                return 2
    if not SPEC.is_file():
        print("error: design spec not found at %s" % SPEC)
        return 2

    keep = Path(a.keep).resolve() if a.keep else None
    tmp = tempfile.mkdtemp(prefix="ipi-eval-")
    failures = []
    try:
        base = keep or Path(tmp)
        for name, checker in repos.items():
            repo_dir = base / name / "repo"
            if repo_dir.exists():
                shutil.rmtree(repo_dir)
            repo_dir.mkdir(parents=True)
            materialise(HERE / "fixtures" / name, repo_dir)
            modes = [(None, "deterministic")]
            if a.analyst_root:
                modes.append((str(Path(a.analyst_root) / (name + ".json")), "analyst"))
            for analyst, label in modes:
                merged = pipeline(repo_dir, base / name / label, analyst)
                for msg in checker(merged, expectations[name], bool(analyst)):
                    failures.append("%s [%s]: %s" % (name, label, msg))
    except RuntimeError as e:
        print("error: %s" % e)
        return 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for f in failures:
        print("FAIL " + f)
    print("FAIL" if failures else "PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
