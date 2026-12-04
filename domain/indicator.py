"""SLI, exclusions, multi-window burn rate, budget, and internal amplification. Standard library only."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence


@dataclass(frozen=True)
class ExclusionRule:
    id: str
    enabled: bool = True
    match: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LadderTier:
    tier: int
    long_s: int
    short_s: int
    factor: float
    action: str = "page"


def row_matches(match: Mapping[str, Any], row: Mapping[str, Any]) -> bool:
    for key, want in match.items():
        if key.endswith("_gte"):
            ok = row[key[:-4]] >= want
        elif key.endswith("_gt"):
            ok = row[key[:-3]] > want
        else:
            ok = row.get(key) == want
        if not ok:
            return False
    return True


def _is_err(row: Mapping[str, Any]) -> int:
    return 1 if row["outcome"] == "error" else 0


def _tally(rows: Sequence[Mapping[str, Any]], rules: Sequence[ExclusionRule], span: int):
    active = [r for r in rules if r.enabled]
    removed = {r.id: 0 for r in active}
    removed_failed = {r.id: 0 for r in active}
    total = bad = 0
    err_s = [0] * span
    tot_s = [0] * span
    routes: dict[str, list[int]] = {}
    for row in rows:
        err = _is_err(row)
        hit = next((r.id for r in active if row_matches(r.match, row)), None)
        if hit:
            removed[hit] += 1
            removed_failed[hit] += err
            continue
        total += 1
        bad += err
        t = min(max(int(row["timestamp"]), 0), span - 1)
        tot_s[t] += 1
        err_s[t] += err
        rt = routes.setdefault(row["route"], [0, 0])
        rt[0] += 1
        rt[1] += err
    return total, bad, removed, removed_failed, err_s, tot_s, routes


def _window_rate(err_s, tot_s, span, window_s, rps, assumption) -> float:
    use = min(window_s, span)
    lo = span - use
    bad = sum(err_s[lo:])
    tot = sum(tot_s[lo:])
    if window_s > span and assumption == "clean_prior":
        tot += rps * (window_s - span)
    return bad / tot if tot else 0.0


def _burn(error_rate: float, objective: float) -> float:
    return round(error_rate / (1 - objective), 6)


def compute_indicator(rows: Iterable[Mapping[str, Any]], *, objective: float,
                      rules: Sequence[ExclusionRule], ladder: Sequence[LadderTier],
                      window_seconds: int = 300, rps: float = 100.0, window_days: int = 30,
                      assumption: str = "sustained") -> dict[str, Any]:
    if not 0 < objective < 1:
        raise ValueError("objective must be between 0 and 1")
    if assumption not in ("sustained", "clean_prior"):
        raise ValueError("assumption must be 'sustained' or 'clean_prior'")
    rows = list(rows)
    span = window_seconds
    total, bad, removed, removed_failed, err_s, tot_s, routes = _tally(rows, rules, span)
    err_rate = bad / total if total else 0.0

    exclusions = []
    for r in rules:
        if not r.enabled:
            exclusions.append({"rule": r.id, "enabled": False, "match": dict(r.match),
                               "removed": 0, "removed_failed": 0})
            continue
        without = [x if x.id != r.id else ExclusionRule(x.id, False, x.match) for x in rules]
        t2, b2, *_ = _tally(rows, without, span)
        e2 = b2 / t2 if t2 else 0.0
        exclusions.append({
            "rule": r.id, "enabled": True, "match": dict(r.match),
            "removed": removed[r.id], "removed_failed": removed_failed[r.id],
            "indicator_without_rule": {"user_visible_total": t2, "failed": b2,
                                       "error_rate": e2, "sli": 1 - e2,
                                       "burn_rate": _burn(e2, objective)},
        })

    tiers = []
    for t in ladder:
        row = {"tier": t.tier, "long_s": t.long_s, "short_s": t.short_s,
               "factor": t.factor, "action": t.action}
        for label, mode in (("", assumption), ("_if_clean_prior", "clean_prior")):
            lg = _burn(_window_rate(err_s, tot_s, span, t.long_s, rps, mode), objective)
            sh = _burn(_window_rate(err_s, tot_s, span, t.short_s, rps, mode), objective)
            row[f"burn_long{label}"] = lg
            row[f"burn_short{label}"] = sh
            row[f"fired{label}"] = lg >= t.factor and sh >= t.factor
        tiers.append(row)
    fired = [t for t in tiers if t["fired"]]

    attempts = len(rows)
    failed_attempts = sum(_is_err(r) for r in rows)
    retry_attempts = sum(1 for r in rows if r["attempt_number"] > 1)
    first_attempts = attempts - retry_attempts
    failed_first = sum(_is_err(r) for r in rows if r["attempt_number"] == 1)

    budget_total = rps * 86400 * window_days * (1 - objective)
    return {
        "objective": objective, "assumption": assumption,
        "window_seconds": window_seconds, "requests_per_second": rps,
        "total_requests": attempts, "raw_errors": failed_attempts,
        "user_visible_total": total, "user_visible_errors": bad,
        "sli": 1 - err_rate, "error_rate": err_rate,
        "burn_rate": _burn(err_rate, objective),
        "exclusions": exclusions,
        "tiers": tiers, "page": bool(fired),
        "highest_tier": min((t["tier"] for t in fired), default=None),
        "budget": {"window_days": window_days, "total_failures_allowed": budget_total,
                   "consumed_failures": bad,
                   "consumed_pct": (bad / budget_total * 100) if budget_total else 0.0},
        "internal": {
            "attempts": attempts, "failed_attempts": failed_attempts,
            "retry_attempts": retry_attempts,
            "internal_error_rate": failed_attempts / attempts if attempts else 0.0,
            "user_visible_error_rate": err_rate,
            "attempts_per_failed_request": (failed_attempts / failed_first) if failed_first else 1.0,
            "load_amplification": attempts / first_attempts if first_attempts else 1.0,
            "counters": {"attempts_total": attempts, "retry_attempts": retry_attempts},
        },
        "routes": [{"route": k, "user_visible_total": v[0], "user_visible_errors": v[1],
                    "error_rate": v[1] / v[0]} for k, v in sorted(routes.items()) if v[1] > 0],
    }