# VENDORED from shared/evalkit.py. Edit shared/ and run scripts/sync_shared.py.
"""Expected-finding matcher for eval corpora. Standard library only, import-safe."""

_CONF = {"POSSIBLE": 1, "LIKELY": 2, "CONFIRMED": 3}


def match_expected(findings: list[dict], expected: list[dict]) -> list[str]:
    failures = []
    for e in expected:
        need = _CONF[e["min_confidence"]]
        ok = any(f.get("rule") == e["rule"] and f.get("file") == e["file"]
                 and f.get("line") == e["line"]
                 and _CONF.get(f.get("confidence"), 0) >= need
                 for f in findings)
        if not ok:
            failures.append("missing %s at %s:%s (min %s)" % (
                e["rule"], e["file"], e["line"], e["min_confidence"]))
    return failures
