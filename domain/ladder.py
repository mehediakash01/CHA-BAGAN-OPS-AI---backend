"""Recovery ladder planner. Standard library only."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

LADDER = ("retry_with_backoff", "refresh", "circuit_break", "fall_back",
          "roll_back", "quarantine", "escalate")


@dataclass(frozen=True)
class PlannedAction:
    ladder_level: str
    action: str
    target: str
    field: str | None
    desired_value: str | None
    idempotency_class: str
    reversibility: str
    blast_radius: str
    rationale: str

    @property
    def changes_state(self) -> bool:
        return self.action != "escalate"


def build_plan(attribution: Mapping[str, str]) -> list[PlannedAction]:
    target = f"{attribution['object_kind']}/{attribution['object_name']}"
    actions = [
        PlannedAction(
            "roll_back", "roll_back", target, attribution["field"],
            attribution["previous_value"], "idempotent", "reversible", "single_object",
            f"Set {attribution['field']} back to {attribution['previous_value']} "
            f"(was {attribution['current_value']} since commit {attribution['change_event']}). "
            f"Undo by re-applying {attribution['current_value']}."),
        PlannedAction(
            "escalate", "escalate", target, None, None, "idempotent", "reversible", "none",
            "Hand over to a human with the full evidence bundle if the roll back "
            "does not recover the indicator."),
    ]
    return sorted(actions, key=lambda a: LADDER.index(a.ladder_level))