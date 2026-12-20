#!/usr/bin/env python3
"""Vendor shared/*.py into every plugins/*/skills/*/lib/ directory."""
import sys
from pathlib import Path

HEADER = "# VENDORED from shared/%s. Edit shared/ and run scripts/sync_shared.py.\n"
MARK = "# VENDORED from shared/"


def _norm(text: str) -> str:
    return text.replace("\r\n", "\n")


def sync(root: Path, check: bool) -> list:
    root = Path(root)
    shared = sorted((root / "shared").glob("*.py"))
    names = {p.name for p in shared}
    drift = []
    skills = sorted(p for p in (root / "plugins").glob("*/skills/*") if p.is_dir())
    for skill in skills:
        lib = skill / "lib"
        if not check:
            lib.mkdir(exist_ok=True)
        for src in shared:
            want = HEADER % src.name + _norm(src.read_text(encoding="utf-8"))
            dest = lib / src.name
            have = _norm(dest.read_text(encoding="utf-8")) if dest.exists() else None
            if have != want:
                drift.append(dest.relative_to(root).as_posix())
                if not check:
                    with open(dest, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(want)
        if lib.is_dir():
            for f in sorted(lib.glob("*.py")):
                if f.name in names:
                    continue
                first = f.read_text(encoding="utf-8").split("\n", 1)[0]
                if first.startswith(MARK):
                    drift.append(f.relative_to(root).as_posix())
                    if not check:
                        f.unlink()
    return drift


def main(argv: list) -> int:
    check = "--check" in argv
    root = Path(__file__).resolve().parent.parent
    drift = sync(root, check)
    for d in drift:
        print(("DRIFT: " if check else "synced: ") + d)
    return 1 if (check and drift) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
