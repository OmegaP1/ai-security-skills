# VENDORED from shared/report_common.py. Edit shared/ and run scripts/sync_shared.py.
"""Markdown report helpers. Standard library only, import-safe."""
import re


def md_cell(s: str, limit: int = 120) -> str:
    s = re.sub(r"\s*[\r\n]+\s*", " ", str(s)).replace("|", "\\|")
    if len(s) > limit:
        s = s[:limit] + "..."
    longest = max((len(r) for r in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return fence + pad + s + pad + fence


def table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        lines.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(lines)


def not_checked_section(items: list[dict], standing: list[dict] = ()) -> str:
    """Skipped items (untrusted text, escaped), then standing items (fixed text, plain)."""
    out = ["## What was not checked", ""]
    if not items:
        out.append("- No files were skipped by the scan." if standing else "- Nothing was skipped.")
    for it in items:
        out.append("- %s: %s" % (md_cell(it.get("path", ""), 200), md_cell(it.get("reason", ""), 200)))
    for it in standing:
        out.append("- %s: %s" % (it["path"], it["reason"]))
    return "\n".join(out) + "\n"
