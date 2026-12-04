"""Incident lifecycle state machine. Standard library only."""
from __future__ import annotations

ALLOWED: dict[str, set[str]] = {
    "DETECTED": {"ATTRIBUTING"},
    "ATTRIBUTING": {"ATTRIBUTED", "NEEDS_REVIEW"},
    "NEEDS_REVIEW": {"ATTRIBUTING"},
    "ATTRIBUTED": {"PLANNING"},
    "PLANNING": {"AWAITING_APPROVAL", "EXECUTING", "ESCALATED"},
    "AWAITING_APPROVAL": {"EXECUTING", "NEEDS_REVIEW"},
    "EXECUTING": {"VERIFYING", "ESCALATED"},
    "VERIFYING": {"RESOLVED", "PLANNING", "ESCALATED"},
    "ESCALATED": {"PLANNING"},
    "RESOLVED": {"ATTRIBUTING"},
}
STATUSES = frozenset(ALLOWED)


class InvalidTransition(Exception):
    def __init__(self, current: str, target: str):
        super().__init__(f"{current} -> {target}")
        self.current = current
        self.target = target


def can_transition(current: str, target: str) -> bool:
    return target in ALLOWED.get(current, set())


def transition(current: str, target: str, *, has_verification: bool = True,
               has_closure: bool = True) -> str:
    if not can_transition(current, target):
        raise InvalidTransition(current, target)
    if target == "RESOLVED" and not (has_verification and has_closure):
        raise InvalidTransition(current, target)
    return target