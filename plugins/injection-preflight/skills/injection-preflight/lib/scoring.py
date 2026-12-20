# VENDORED from shared/scoring.py. Edit shared/ and run scripts/sync_shared.py.
"""Exposure x impact scoring. Standard library only, import-safe."""

EXPOSURE = {1: 3, 2: 2, 3: 1}
CONF_ORDER = {"POSSIBLE": 1, "LIKELY": 2, "CONFIRMED": 3}
BAND_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def band(exposure: int, impact: int) -> str:
    score = exposure * impact
    if score >= 9:
        return "CRITICAL"
    if score >= 6:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    return "LOW"


def cap(conf: str, ceiling: str) -> str:
    """Return the lower of two confidence values."""
    return conf if CONF_ORDER[conf] <= CONF_ORDER[ceiling] else ceiling
