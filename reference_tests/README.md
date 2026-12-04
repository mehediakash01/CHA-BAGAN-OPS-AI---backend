# Test cases

| File | Contents |
|---|---|
| `acceptance/cases-part1.json` | Scenarios A-H: expected counts per exclusion rule, user-visible error rate, burn rate, attribution and behaviour (statement Section 13, Appendices A and C), with the Section 17 corrected values where they differ |
| `acceptance/cases-part2.json` | Scenarios I-R and the agentic checks (statement Sections 20 and 21) |
| `check_cases.py` | Confirms the Part I numbers against the fixtures, for any seed |

```bash
python tests/check_cases.py
python tests/check_cases.py --fixtures path/to/regenerated/fixtures
```

Use the cases to check your own platform: load each fixture, then compare your platform's numbers and decisions with `expected_behaviour`. Burn rates are for the 5-minute fixture window against a 99.9% objective; change the objective in your configuration and they should recompute.
