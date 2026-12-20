#!/usr/bin/env python3
"""Build the injection-preflight inventory: which files exist, their tier and kind,
and what was not checked. Standard library only, no network."""
import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEP_DIRS = {"node_modules", "vendor", ".venv", "venv", "site-packages"}
INSTRUCTION_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", "SKILL.md",
                     ".cursorrules", ".windsurfrules", ".clinerules"}
ALWAYS_INCLUDE = (".claude/settings.local.json", "CLAUDE.local.md", ".mcp.json")
DOC_EXT = {".md", ".mdx", ".rst", ".txt"}
DATA_EXT = {".json", ".yaml", ".yml", ".csv"}
SOURCE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb",
              ".sh", ".ps1", ".c", ".cc", ".cpp", ".h", ".cs", ".php"}
MAX_FILE = 1024 * 1024
MAX_DATA = 256 * 1024
GIT_TIMEOUT = 30
BINARY_REASON = "binary or unsupported type"


def read_text(path):
    """Decode a file: UTF-16 BOM -> utf-16, UTF-8 BOM stripped, else utf-8 with replacement."""
    data = Path(path).read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="replace")


def _git(root, args, input_bytes=None):
    try:
        return subprocess.run(["git"] + args, cwd=str(root), input=input_bytes,
                              capture_output=True, timeout=GIT_TIMEOUT, shell=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _is_work_tree(root):
    if not shutil.which("git"):
        return False
    r = _git(root, ["rev-parse", "--is-inside-work-tree"])
    return bool(r and r.returncode == 0 and r.stdout.strip() == b"true")


def _git_ignored(root, rels):
    """Return the set of ignored paths, or None if git could not answer."""
    if not rels:
        return set()
    data = b"\0".join(p.encode("utf-8", "surrogateescape") for p in rels) + b"\0"
    r = _git(root, ["check-ignore", "-z", "--stdin"], data)
    if r is None or r.returncode not in (0, 1):
        return None
    return {p.decode("utf-8", "surrogateescape") for p in r.stdout.split(b"\0") if p}


def _git_dirty(root):
    r = _git(root, ["status", "--porcelain"])
    if r is None or r.returncode != 0:
        return None
    return bool(r.stdout.strip())


def _submodules(root):
    paths = []
    gm = Path(root) / ".gitmodules"
    if gm.is_file():
        for line in read_text(gm).splitlines():
            m = re.match(r"\s*path\s*=\s*(.+?)\s*$", line)
            if m:
                paths.append(m.group(1).strip().strip("/").replace("\\", "/"))
    return [p for p in paths if p]


def _dep_root(parts, submodules):
    """Return the dependency-dir prefix (as a path string) containing this path, else None."""
    for i, seg in enumerate(parts[:-1]):
        if seg in DEP_DIRS:
            return "/".join(parts[:i + 1])
    rel = "/".join(parts)
    for sm in submodules:
        if rel == sm or rel.startswith(sm + "/"):
            return sm
    return None


def _has_seq(dirs, seq):
    n = len(seq)
    return any(tuple(dirs[i:i + n]) == seq for i in range(len(dirs) - n + 1))


def _always_include(rel):
    return (rel in ALWAYS_INCLUDE or rel.endswith("/CLAUDE.local.md")
            or rel.endswith("/.mcp.json") or rel.startswith(".cursor/")
            or "/.cursor/" in rel)


def _classify(rel, dep_root):
    """Return (tier, kind) or None if the path is not a supported type."""
    parts = rel.split("/")
    name = parts[-1]
    dirs = parts[:-1]
    ext = os.path.splitext(name)[1].lower()
    if dep_root:
        if name.upper().startswith("README") or ext == ".md":
            return 3, "dep_doc"
        if name in ("package.json", "METADATA", "PKG-INFO"):
            return 3, "dep_manifest"
        return None
    if (name in INSTRUCTION_NAMES or _has_seq(dirs, (".cursor", "rules"))
            or rel == ".github/copilot-instructions.md"
            or rel.endswith("/.github/copilot-instructions.md")
            or _has_seq(dirs, (".claude", "agents")) or _has_seq(dirs, (".claude", "commands"))):
        return 1, "instruction"
    if ((dirs and dirs[-1] == ".claude" and fnmatch.fnmatch(name, "settings*.json"))
            or name == ".mcp.json" or rel.endswith(".vscode/tasks.json")
            or ".devcontainer" in dirs):
        return 1, "agent_config"
    if (ext in DOC_EXT or "docs" in dirs or _has_seq(dirs, (".github", "ISSUE_TEMPLATE"))
            or "PULL_REQUEST_TEMPLATE" in name):
        return 2, "doc"
    if ext == ".ipynb":
        return 2, "notebook"
    if ext in DATA_EXT:
        return 2, "data"
    if ext in SOURCE_EXT:
        return 2, "source"
    return None


def _inside(real_root, target):
    try:
        return os.path.commonpath([real_root, target]) == real_root
    except ValueError:  # different drives
        return False


def _ext_key(name):
    ext = os.path.splitext(name)[1].lower()
    return "*" + ext if ext else "(no extension)"


def build_inventory(root):
    root = Path(root).resolve()
    submodules = _submodules(root)
    real_root = os.path.realpath(str(root))

    entries = []       # (rel, abs, classification, dep_root)
    not_checked = []   # individual items
    groups = {}        # ext key -> count
    dep_other = {}     # dep root -> count of silently skipped files
    dep_seen = set()
    manifests = False

    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        reldir = os.path.relpath(dirpath, str(root)).replace(os.sep, "/")
        reldir = "" if reldir == "." else reldir
        for d in dirnames:
            rd = (reldir + "/" + d) if reldir else d
            if d in DEP_DIRS or rd in submodules:
                dep_seen.add(rd)
        for fn in filenames:
            rel = (reldir + "/" + fn) if reldir else fn
            absp = os.path.join(dirpath, fn)
            parts = rel.split("/")
            if os.path.islink(absp):
                if not _inside(real_root, os.path.realpath(absp)):
                    not_checked.append({"path": rel, "reason": "symlink outside repo"})
                    continue
                if not os.path.isfile(absp):
                    continue
            dep_root = _dep_root(parts, submodules)
            if not dep_root and (fn in ("package.json", "pyproject.toml")
                                 or re.match(r"requirements.*\.txt$", fn)):
                manifests = True
            entries.append((rel, absp, dep_root))

    # .gitignore filtering
    is_git = _is_work_tree(root)
    gitignore_applied = False
    dirty = None
    if is_git:
        dirty = _git_dirty(root)
        cands = [e[0] for e in entries if not e[2] and not _always_include(e[0])]
        ignored = _git_ignored(root, cands)
        if ignored is not None:
            gitignore_applied = True
            entries = [e for e in entries if e[0] not in ignored]

    files = []
    for rel, absp, dep_root in entries:
        name = rel.rsplit("/", 1)[-1]
        cls = _classify(rel, dep_root)
        if dep_root:
            if cls is None:
                dep_other[dep_root] = dep_other.get(dep_root, 0) + 1
                continue
        elif cls is None:
            groups[_ext_key(name)] = groups.get(_ext_key(name), 0) + 1
            continue
        try:
            size = os.path.getsize(absp)
            with open(absp, "rb") as fh:
                head = fh.read(8192)
        except OSError:
            not_checked.append({"path": rel, "reason": "unreadable"})
            continue
        if size > MAX_FILE:
            if dep_root:
                dep_other[dep_root] = dep_other.get(dep_root, 0) + 1
            else:
                not_checked.append({"path": rel, "reason": "over 1 MB"})
            continue
        if b"\0" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
            if dep_root:
                dep_other[dep_root] = dep_other.get(dep_root, 0) + 1
            else:
                groups[_ext_key(name)] = groups.get(_ext_key(name), 0) + 1
            continue
        tier, kind = cls
        if kind == "data" and size > MAX_DATA:
            not_checked.append({"path": rel, "reason": "data file over 256 KB"})
            continue
        files.append({"path": rel, "tier": tier, "kind": kind})

    for key, n in sorted(groups.items()):
        not_checked.append({"path": "%s (%d files)" % (key, n), "reason": BINARY_REASON})
    for dep, n in sorted(dep_other.items()):
        not_checked.append({"path": "%s/** (%d other files)" % (dep, n),
                            "reason": "dependency code not scanned"})
    deps_installed = bool(dep_seen)
    if manifests and not deps_installed:
        not_checked.append({"path": "dependencies", "reason": "not installed, tier 3 not checked"})

    files.sort(key=lambda f: f["path"])
    not_checked.sort(key=lambda n: (n["path"], n["reason"]))
    return {"root": str(root), "is_git": is_git, "dirty": dirty,
            "deps_installed": deps_installed, "gitignore_applied": gitignore_applied,
            "files": files, "not_checked": not_checked}


OUT_NAME = "inventory.json"


def check_out(out, root):
    """Return an error message if the output path is not allowed, else None."""
    if Path(out).name != OUT_NAME:
        return "refusing to write %s: the output file must be named %s" % (out, OUT_NAME)
    real_root = os.path.normcase(os.path.realpath(str(root)))
    target = os.path.normcase(os.path.realpath(os.path.abspath(out)))
    if _inside(real_root, target):
        return "refusing to write %s: the output must be outside the scanned repository" % out
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the injection-preflight inventory.")
    ap.add_argument("root")
    ap.add_argument("-o", "--out", help="output path; the file name must be " + OUT_NAME)
    args = ap.parse_args(argv)
    root = Path(args.root)
    if not root.is_dir():
        print("not a directory: %s" % args.root, file=sys.stderr)
        return 3
    if args.out:
        err = check_out(args.out, root)
        if err:
            print(err, file=sys.stderr)
            return 2
    text = json.dumps(build_inventory(root), indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    if sys.version_info < (3, 10):
        sys.exit("injection-preflight needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])
    sys.exit(main())
