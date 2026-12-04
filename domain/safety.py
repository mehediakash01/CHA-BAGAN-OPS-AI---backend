"""Safety gate Chain of Responsibility. Standard library only."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Sequence

BOT_MARKERS = ("bot", "ci-", "svc-", "service-account", "argocd", "flux",
               "controller", "github-actions", "automation")
DEFAULT_L3_ALLOWLIST = ("retry_with_backoff", "refresh", "circuit_break", "roll_back")


def is_human_principal(author: str, human_principals: Sequence[str] = ()) -> bool:
    a = (author or "").lower()
    if a in {p.lower() for p in human_principals}:
        return True
    local = a.split("@")[0]
    return not any(m in local for m in BOT_MARKERS)


@dataclass(frozen=True)
class ChangeInfo:
    object_ref: str
    repository: str
    author: str
    committed_at: datetime
    message: str
    commit_sha: str = ""
    declared_emergency: bool = False
    is_human: bool = True


@dataclass(frozen=True)
class Controller:
    name: str
    app: str
    path: str
    self_heal: bool
    revert_within_seconds: int | None = None


@dataclass(frozen=True)
class ActionInfo:
    action: str
    idempotency_class: str
    reversibility: str
    blast_radius: str = "single_object"


@dataclass
class SafetyContext:
    now: datetime
    target: str
    change: ChangeInfo | None
    action: ActionInfo
    controllers: Sequence[Controller] = ()
    approved: bool = False
    autonomy_level: int = 1
    emergency_pattern: str = "^EMERGENCY-"
    human_hold_minutes: int = 30
    l3_allowlist: Sequence[str] = DEFAULT_L3_ALLOWLIST


@dataclass(frozen=True)
class Verdict:
    ok: bool
    guard: str
    reason: str = ""
    outcome: str = ""
    details: dict = field(default_factory=dict)


def human_recency(ctx: SafetyContext) -> Verdict:
    c = ctx.change
    if c is None or not c.is_human:
        return Verdict(True, "human_recency")
    age_min = (ctx.now - c.committed_at).total_seconds() / 60
    if age_min < ctx.human_hold_minutes:
        return Verdict(False, "human_recency",
                       f"{c.author} changed {ctx.target} {age_min:g} minutes ago "
                       f"(hold is {ctx.human_hold_minutes} minutes)",
                       "needs_approval",
                       {"author": c.author, "age_minutes": round(age_min, 1),
                        "commit": c.commit_sha, "message": c.message})
    return Verdict(True, "human_recency")


def emergency_pattern(ctx: SafetyContext) -> Verdict:
    c = ctx.change
    if c is not None and (c.declared_emergency or re.search(ctx.emergency_pattern, c.message)):
        return Verdict(False, "emergency_pattern",
                       f"change {c.commit_sha} is a declared emergency change "
                       f"({ctx.emergency_pattern})", "needs_approval",
                       {"commit": c.commit_sha, "message": c.message})
    return Verdict(True, "emergency_pattern")


def self_heal_owner(ctx: SafetyContext) -> Verdict:
    c = ctx.change
    if c is None:
        return Verdict(True, "self_heal_owner")
    for ctl in ctx.controllers:
        if ctl.self_heal and ctl.path == c.repository:
            return Verdict(False, "self_heal_owner",
                           f"{ctl.name} (app {ctl.app}) has self-heal on {ctl.path} and "
                           f"will revert an out-of-band change to {ctx.target}"
                           + (f" within {ctl.revert_within_seconds}s"
                              if ctl.revert_within_seconds else ""),
                           "escalate",
                           {"controller": ctl.name, "app": ctl.app, "path": ctl.path,
                            "revert_within_seconds": ctl.revert_within_seconds})
    return Verdict(True, "self_heal_owner")


def idempotency_class(ctx: SafetyContext) -> Verdict:
    a = ctx.action
    if a.idempotency_class != "idempotent" or a.reversibility != "reversible":
        return Verdict(False, "idempotency_class",
                       f"{a.action} is {a.idempotency_class}/{a.reversibility}; "
                       "only idempotent, reversible actions may run unattended",
                       "needs_approval")
    return Verdict(True, "idempotency_class")


def blast_radius(ctx: SafetyContext) -> Verdict:
    if ctx.action.blast_radius in ("wide", "unknown"):
        return Verdict(False, "blast_radius",
                       f"blast radius is {ctx.action.blast_radius}", "needs_approval")
    return Verdict(True, "blast_radius")


def autonomy_level(ctx: SafetyContext) -> Verdict:
    if ctx.autonomy_level < 3 or ctx.action.action not in ctx.l3_allowlist:
        return Verdict(False, "autonomy_level",
                       f"autonomy level L{ctx.autonomy_level} requires a human to approve "
                       f"{ctx.action.action}", "needs_approval",
                       {"level": ctx.autonomy_level})
    return Verdict(True, "autonomy_level")


GUARDS: list[Callable[[SafetyContext], Verdict]] = [
    human_recency, emergency_pattern, self_heal_owner,
    idempotency_class, blast_radius, autonomy_level,
]


@dataclass
class ChainResult:
    outcome: str
    refusals: list[Verdict] = field(default_factory=list)
    satisfied: list[Verdict] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)


def run_chain(ctx: SafetyContext, guards: Sequence[Callable[[SafetyContext], Verdict]] = GUARDS
              ) -> ChainResult:
    res = ChainResult(outcome="allow")
    for g in guards:
        v = g(ctx)
        if v.ok:
            res.passed.append(v.guard)
            continue
        if v.outcome == "escalate":
            res.refusals.append(v)
            break
        if ctx.approved:
            res.satisfied.append(v)
        else:
            res.refusals.append(v)
    if any(v.outcome == "escalate" for v in res.refusals):
        res.outcome = "escalate"
    elif res.refusals:
        res.outcome = "needs_approval"
    return res