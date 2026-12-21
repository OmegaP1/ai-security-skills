#!/usr/bin/env python3
"""Run injection-preflight deterministic-only over the pinned public corpus.

  python run_corpus.py --workdir DIR [--only OWNER/NAME ...]

For each {"repo", "sha"} in corpus.json this fetches exactly that commit (depth 1)
into DIR/<owner>__<name>/repo, then runs inventory, scan and report with no analyst
into DIR/<owner>__<name>/out, and prints one table row per repo.

The clones are untrusted. Nothing in them is executed: no hooks (hooksPath points at
an empty folder), no LFS smudge, no submodules, no symlinks. Only git and the plugin's
own scripts run. Keep DIR outside this repository.

Dev tool, not run in CI. It is the only script in the plugin that uses the network.
"""
import sys

if sys.version_info < (3, 10):
    sys.exit("injection-preflight needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])

import argparse
import json
import os
import subprocess
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "skills" / "injection-preflight" / "scripts"
SCANNED_AT = "2026-12-20T00:00:00Z"
BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CONFS = ("CONFIRMED", "LIKELY", "POSSIBLE")


def _git(args, cwd, hooks_dir):
    # Drop every inherited GIT_* variable (GIT_DIR, GIT_WORK_TREE, GIT_CONFIG_*, ...) so git
    # can only act on the clone folder it is run in, never on this worktree.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    cmd = ["git", "-c", "core.hooksPath=" + str(hooks_dir), "-c", "core.symlinks=false", "-c", "core.longpaths=true",
           "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
           "-c", "protocol.file.allow=never", "-c", "submodule.recurse=false"] + args
    p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), p.stderr.strip()))
    return p.stdout.strip()


def fetch(repo, sha, dest, hooks_dir):
    """Check out repo@sha into dest. Reuse dest when it is already at sha."""
    if (dest / ".git").is_dir():
        try:
            if _git(["rev-parse", "HEAD"], dest, hooks_dir) == sha:
                return
        except RuntimeError:
            pass
        raise RuntimeError("%s exists at another commit; remove it first" % dest)
    dest.mkdir(parents=True, exist_ok=True)
    _git(["init", "-q"], dest, hooks_dir)
    _git(["remote", "add", "origin", "https://github.com/%s.git" % repo], dest, hooks_dir)
    _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", sha], dest, hooks_dir)
    _git(["checkout", "-q", "--detach", "FETCH_HEAD"], dest, hooks_dir)
    head = _git(["rev-parse", "HEAD"], dest, hooks_dir)
    if head != sha:
        raise RuntimeError("%s: checked out %s, expected %s" % (repo, head, sha))


def run_script(script, *args):
    p = subprocess.run([sys.executable, "-I", str(SCRIPTS / script)] + [str(a) for a in args],
                       capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError("%s failed (exit %d): %s" % (script, p.returncode, p.stderr.strip()))


def pipeline(repo_dir, out_dir):
    """Deterministic-only run, the same way run_eval.py does it: report.py gets no --analyst."""
    out_dir.mkdir(parents=True, exist_ok=True)
    inv, scan = out_dir / "inventory.json", out_dir / "scan.json"
    run_script("inventory.py", repo_dir, "-o", inv)
    run_script("scan.py", inv, "-o", scan)
    run_script("report.py", "--scan", scan, "--scanned-at", SCANNED_AT,
               "-o", out_dir / "INJECTION-PREFLIGHT.md", "--json", out_dir / "findings.json")
    merged = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    n_cand = len(json.loads(scan.read_text(encoding="utf-8")).get("candidates", []))
    return merged, n_cand


def row(repo, merged, n_cand, secs):
    ft = merged.get("inventory", {}).get("files_by_tier", {})
    bands = Counter(f["band"] for f in merged["findings"])
    confs = Counter(f["confidence"] for f in merged["findings"])
    return [repo, "%s/%s/%s" % (ft.get("1", 0), ft.get("2", 0), ft.get("3", 0)),
            " ".join("%s=%d" % (b[0], bands[b]) for b in BANDS),
            " ".join("%s=%d" % (c[0], confs[c]) for c in CONFS),
            str(n_cand), "%.1f" % secs]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--workdir", required=True, help="folder for clones and outputs, outside this repo")
    ap.add_argument("--only", nargs="*", help="run only these owner/name entries")
    a = ap.parse_args(argv)

    work = Path(a.workdir).resolve()
    here_repo = HERE.parents[2]
    if work == here_repo or here_repo in work.parents:
        print("error: --workdir must be outside %s" % here_repo)
        return 2
    corpus = json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))["repos"]
    if a.only:
        corpus = [c for c in corpus if c["repo"] in a.only]
    hooks_dir = work / "_no-hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)

    head = ["Repo", "Files t1/t2/t3", "Findings by band (C H M L)", "By confidence (C L P)",
            "Candidates", "Seconds"]
    print("| " + " | ".join(head) + " |")
    print("|" + "---|" * len(head))
    errors = 0
    for c in corpus:
        slot = work / c["repo"].replace("/", "__")
        try:
            fetch(c["repo"], c["sha"], slot / "repo", hooks_dir)
            t0 = time.perf_counter()
            merged, n_cand = pipeline(slot / "repo", slot / "out")
            secs = time.perf_counter() - t0
        except RuntimeError as e:
            errors += 1
            print("| %s | error: %s |" % (c["repo"], str(e).replace("\n", " ")[:200]))
            continue
        print("| " + " | ".join(row(c["repo"], merged, n_cand, secs)) + " |", flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
