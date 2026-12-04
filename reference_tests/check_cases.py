#!/usr/bin/env python3
"""Check that tests/acceptance/cases-part1.json agrees with the fixtures.

    python tests/check_cases.py                    # committed fixtures
    python tests/check_cases.py --fixtures DIR     # e.g. a regenerated set
"""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = {"canary-route": lambda r: r["is_canary"],
         "mesh-local-rate-limit": lambda r: r["mesh_rejected"],
         "retried-attempt": lambda r: r["attempt_number"] > 1}


def rows(path):
    d = json.loads(path.read_text(encoding="utf-8"))
    cols = d["request_observations"]["columns"]
    return [dict(zip(cols, r)) for r in d["request_observations"]["rows"]]


def measure(reqs):
    excluded = {k: sum(1 for r in reqs if f(r)) for k, f in RULES.items()}
    kept = [r for r in reqs if not any(f(r) for f in RULES.values())]
    errs = sum(r["outcome"] == "error" for r in kept)
    return {"requests": len(reqs), "raw_errors": sum(r["outcome"] == "error" for r in reqs),
            "excluded": excluded, "errors": errs, "total": len(kept)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=str(ROOT / "fixtures"))
    fx = Path(ap.parse_args().fixtures)
    spec = json.loads((ROOT / "tests/acceptance/cases-part1.json").read_text(encoding="utf-8"))
    bad = 0

    def check(ok, msg):
        nonlocal bad
        bad += not ok
        print(("PASS " if ok else "FAIL ") + msg)

    for c in spec["cases"]:
        m = measure(rows(fx / c["fixture"]))
        check(m["requests"] == c["requests"] and m["raw_errors"] == c["raw_errors"],
              f'{c["id"]}: {m["raw_errors"]} / {m["requests"]} raw')
        for rule, n in c.get("excluded", {}).items():
            check(m["excluded"][rule] == n, f'{c["id"]}: {rule} removes {n}')
        uv = c.get("user_visible")
        if uv:
            check((m["errors"], m["total"]) == (uv["errors"], uv["total"]),
                  f'{c["id"]}: user-visible {uv["errors"]} / {uv["total"]}')
            burn = m["errors"] / m["total"] / (1 - spec["objective"])
            check(round(burn, 1) == round(uv["burn_rate"], 1) or abs(burn - uv["burn_rate"]) < 0.05 * uv["burn_rate"],
                  f'{c["id"]}: burn {burn:.1f}x')
        cor = c.get("corrected", {})
        if "user_visible" in cor:
            mc = measure(rows(fx / "corrected" / c["fixture"]))
            for rule, n in cor.get("excluded", {}).items():
                check(mc["excluded"][rule] == n, f'{c["id"]} corrected: {rule} removes {n}')
            cu = cor["user_visible"]
            check((mc["errors"], mc["total"]) == (cu["errors"], cu["total"]),
                  f'{c["id"]} corrected: user-visible {cu["errors"]} / {cu["total"]}')
    print("\nOK" if not bad else f"\n{bad} FAILED")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
