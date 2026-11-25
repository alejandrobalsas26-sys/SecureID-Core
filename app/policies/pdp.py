"""Policy Decision Point.

Pure function of (subject, action, environment, config). No I/O, no framework
imports: it can be unit tested exhaustively and reasoned about formally.
Order of evaluation is fixed and the first DENY wins. Any internal error ⇒ DENY.
"""
from __future__ import annotations

import ipaddress
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from app.policies.model import (
    ACTION_RULES,
    PERMISSIONS,
    PRIVILEGED_ACTIONS,
    Action,
    Obligation,
    Role,
    Rule,
    Scope,
)

log = logging.getLogger("secureid.pdp")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Subject:
    id: uuid.UUID
    email: str
    role: Role
    department_id: uuid.UUID | None
    bootstrap_pending: bool = False  # F-02: bootstrap admin without MFA + password replacement yet


@dataclass(frozen=True)
class Environment:
    now: datetime  # timezone-aware, server clock
    client_ip: str | None
    amr: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyConfig:
    tz: ZoneInfo
    work_start_minutes: int
    work_end_minutes: int
    work_days: frozenset[int]
    admin_networks: tuple[IPNetwork, ...]
    require_mfa_for_privileged: bool


@dataclass(frozen=True)
class Decision:
    allow: bool
    action: str
    reason: str
    rule: str | None = None
    scope: Scope | None = None
    obligations: frozenset[Obligation] = field(default_factory=frozenset)
    escalation_attempt: bool = False
    privileged: bool = False


# ------------------------------------------------------------- conditions ---
def within_working_hours(now: datetime, cfg: PolicyConfig) -> bool:
    if now.tzinfo is None:  # never trust naive datetimes
        now = now.replace(tzinfo=timezone.utc)
    local = now.astimezone(cfg.tz)
    if local.weekday() not in cfg.work_days:
        return False
    minutes = local.hour * 60 + local.minute
    return cfg.work_start_minutes <= minutes < cfg.work_end_minutes


def ip_allowed(client_ip: str | None, cfg: PolicyConfig) -> bool:
    if not client_ip:
        return False
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in cfg.admin_networks)


# ---------------------------------------------------------------- decide ---
def decide(subject: Subject, action: str, env: Environment, cfg: PolicyConfig) -> Decision:
    try:
        return _decide(subject, action, env, cfg)
    except Exception:  # fail closed
        log.exception("PDP internal error; denying")
        return Decision(False, action, "pdp_error")


def _decide(subject: Subject, action: str, env: Environment, cfg: PolicyConfig) -> Decision:
    try:
        act = Action(action)
    except ValueError:
        return Decision(False, action, "unknown_action")

    privileged = act in PRIVILEGED_ACTIONS
    grant = PERMISSIONS.get(Role(subject.role), {}).get(act)
    if grant is None:
        return Decision(False, action, "rbac_denied", rule="RBAC", escalation_attempt=True, privileged=privileged)
    if privileged and subject.bootstrap_pending:
        # Independent of REQUIRE_MFA_FOR_PRIVILEGED: a bootstrap credential never grants privilege.
        return Decision(False, action, "bootstrap_incomplete", rule="BOOTSTRAP", privileged=privileged)

    for rule in ACTION_RULES.get(act, ()):
        if rule is Rule.ABAC_01_WORK_HOURS and not within_working_hours(env.now, cfg):
            return Decision(False, action, "outside_working_hours", rule=rule.value, privileged=privileged)
        if rule is Rule.ABAC_02_SOURCE_IP and not ip_allowed(env.client_ip, cfg):
            return Decision(False, action, "source_ip_not_allowed", rule=rule.value, privileged=privileged)
        if rule is Rule.MFA_01_PRIVILEGED and cfg.require_mfa_for_privileged and "mfa" not in env.amr:
            return Decision(False, action, "mfa_required", rule=rule.value, privileged=privileged)

    return Decision(
        True, action, "permit", scope=grant.scope, obligations=grant.obligations, privileged=privileged
    )


def config_from_settings(settings) -> PolicyConfig:  # small adapter, keeps PDP framework-free
    return PolicyConfig(
        tz=settings.tz,
        work_start_minutes=settings.work_start_minutes,
        work_end_minutes=settings.work_end_minutes,
        work_days=settings.work_days,
        admin_networks=settings.admin_networks,
        require_mfa_for_privileged=settings.REQUIRE_MFA_FOR_PRIVILEGED,
    )
