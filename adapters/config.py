"""Load YAML configuration into domain objects."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from domain.indicator import ExclusionRule, LadderTier

_UNITS = {"m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str) -> int:
    m = re.fullmatch(r"(\d+)([mhd])", str(text).strip())
    if not m:
        raise ValueError(f"bad duration {text!r} (use e.g. 5m, 1h, 3d)")
    return int(m.group(1)) * _UNITS[m.group(2)]


@dataclass
class ServiceSLO:
    service: str
    objective: float
    window_days: int
    measured_at: str = "gateway-edge"
    budgeting_method: str = "occurrences"


@dataclass
class AppConfig:
    services: dict[str, ServiceSLO]
    exclusions: list[ExclusionRule]
    ladder: list[LadderTier]
    long_window_assumption: str = "sustained"
    safety: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)

    def primary_service(self) -> str:
        return next(iter(self.services))


def load_config(path: str | os.PathLike | None = None) -> AppConfig:
    path = Path(path or os.environ.get("SLO_CONFIG", "config/slo.yaml"))
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    services = {
        name: ServiceSLO(name, float(v["objective"]), int(v.get("window_days", 30)),
                         v.get("measured_at", "gateway-edge"),
                         v.get("budgeting_method", "occurrences"))
        for name, v in raw["services"].items()
    }
    return AppConfig(
        services=services,
        exclusions=[ExclusionRule(e["id"], bool(e.get("enabled", True)), dict(e["match"]))
                    for e in raw["exclusions"]],
        ladder=[LadderTier(int(t["tier"]), parse_duration(t["long"]), parse_duration(t["short"]),
                           float(t["factor"]), t.get("action", "page"))
                for t in raw["burn_rate_ladder"]],
        long_window_assumption=raw.get("long_window_assumption", "sustained"),
        safety=raw.get("safety", {}),
        verification=raw.get("verification", {}),
    )