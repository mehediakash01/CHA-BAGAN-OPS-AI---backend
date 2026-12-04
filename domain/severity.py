"""Severity assessment from measured impact and burn rate. Standard library only."""
from __future__ import annotations

from typing import Any, Mapping


def assess(ind: Mapping[str, Any]) -> dict[str, Any] | None:
    burn = ind["burn_rate"]
    if ind["page"]:
        t = next(t for t in ind["tiers"] if t["fired"])
        return {"severity": "SEV-1",
                "reason": (f"user-visible burn {burn:g}x; tier {t['tier']} paged "
                           f"(long {t['burn_long']:g}x and short {t['burn_short']:g}x "
                           f">= {t['factor']:g}x)")}
    excluded_failed = sum(e["removed_failed"] for e in ind["exclusions"])
    if excluded_failed > 0 and burn < 1:
        rules = ", ".join(f"{e['rule']}={e['removed_failed']}" for e in ind["exclusions"]
                          if e["removed_failed"])
        return {"severity": "SEV-2",
                "reason": (f"degradation confined to an excluded subset ({rules}); "
                           f"user-visible burn {burn:g}x is below every page threshold")}
    if burn >= 1:
        return {"severity": "SEV-3",
                "reason": f"user-visible burn {burn:g}x but no tier sustained on both windows"}
    if ind["raw_errors"] > 0:
        return {"severity": "SEV-3",
                "reason": "anomaly with no measured user-visible impact"}
    return None