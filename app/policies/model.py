"""Formal RBAC model: PA : Role x Action -> Grant | None.

This is the single source of truth for the access control matrix in
docs/security-policy/access-control-model.md. tests/unit/test_pdp.py::test_policy_matrix_cell
asserts every cell.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Role(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    EMPLOYEE = "employee"
    AUDITOR = "auditor"


class Scope(str, Enum):
    SELF = "self"
    OWN = "own"
    DEPARTMENT = "department"
    ANY = "any"


class Obligation(str, Enum):
    EXCLUDE_OWN = "exclude_own"    # AND owner_id <> :subject_id
    EXCLUDE_SELF = "exclude_self"  # AND users.id <> :subject_id


class Rule(str, Enum):
    ABAC_01_WORK_HOURS = "ABAC-01"
    ABAC_02_SOURCE_IP = "ABAC-02"
    MFA_01_PRIVILEGED = "MFA-01"


@dataclass(frozen=True)
class Grant:
    scope: Scope
    obligations: frozenset[Obligation] = field(default_factory=frozenset)


# ---------------------------------------------------------------- actions ---
class Action(str, Enum):
    PROFILE_READ = "profile:read"
    PROFILE_UPDATE = "profile:update"
    PASSWORD_CHANGE = "password:change"
    MFA_MANAGE = "mfa:manage"
    SESSION_REVOKE = "session:revoke"

    DEPARTMENT_READ = "department:read"
    DEPARTMENT_CREATE = "department:create"

    EXPENSE_CREATE = "expense:create"
    EXPENSE_READ = "expense:read"
    EXPENSE_UPDATE = "expense:update"
    EXPENSE_DELETE = "expense:delete"
    EXPENSE_REVIEW = "expense:review"

    USER_READ = "user:read"
    USER_UPDATE = "user:update"
    USER_REVOKE_SESSIONS = "user:revoke_sessions"
    USER_UNLOCK = "user:unlock"

    AUDIT_READ = "audit:read"
    AUDIT_VERIFY = "audit:verify"


A = Action
_self = Grant(Scope.SELF)
_any = Grant(Scope.ANY)
_own = Grant(Scope.OWN)

_BASE: dict[Action, Grant] = {
    A.PROFILE_READ: _self,
    A.PROFILE_UPDATE: _self,
    A.PASSWORD_CHANGE: _self,
    A.MFA_MANAGE: _self,
    A.SESSION_REVOKE: _self,
    A.DEPARTMENT_READ: _any,
}

PERMISSIONS: dict[Role, dict[Action, Grant]] = {
    Role.ADMIN: {
        **_BASE,
        A.DEPARTMENT_CREATE: _any,
        A.USER_READ: _any,
        A.USER_UPDATE: Grant(Scope.ANY, frozenset({Obligation.EXCLUDE_SELF})),
        A.USER_REVOKE_SESSIONS: _any,
        A.USER_UNLOCK: _any,
    },
    Role.MANAGER: {
        **_BASE,
        A.EXPENSE_CREATE: _own,
        A.EXPENSE_READ: Grant(Scope.DEPARTMENT),
        A.EXPENSE_UPDATE: _own,
        A.EXPENSE_DELETE: _own,
        A.EXPENSE_REVIEW: Grant(Scope.DEPARTMENT, frozenset({Obligation.EXCLUDE_OWN})),
    },
    Role.EMPLOYEE: {
        **_BASE,
        A.EXPENSE_CREATE: _own,
        A.EXPENSE_READ: _own,
        A.EXPENSE_UPDATE: _own,
        A.EXPENSE_DELETE: _own,
    },
    Role.AUDITOR: {
        **_BASE,
        A.EXPENSE_READ: _any,
        A.AUDIT_READ: _any,
        A.AUDIT_VERIFY: _any,
    },
}

# ------------------------------------------------------ dynamic rule sets ---
ACTION_RULES: dict[Action, tuple[Rule, ...]] = {
    A.EXPENSE_CREATE: (Rule.ABAC_01_WORK_HOURS,),
    A.EXPENSE_UPDATE: (Rule.ABAC_01_WORK_HOURS,),
    A.EXPENSE_DELETE: (Rule.ABAC_01_WORK_HOURS,),
    A.EXPENSE_REVIEW: (Rule.ABAC_01_WORK_HOURS,),
    A.DEPARTMENT_CREATE: (Rule.ABAC_01_WORK_HOURS, Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.USER_READ: (Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.USER_UPDATE: (Rule.ABAC_01_WORK_HOURS, Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.USER_REVOKE_SESSIONS: (Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.USER_UNLOCK: (Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.AUDIT_READ: (Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
    A.AUDIT_VERIFY: (Rule.ABAC_02_SOURCE_IP, Rule.MFA_01_PRIVILEGED),
}


def privileged_actions() -> frozenset[Action]:
    """Actions granted only to admin and/or auditor: denying one to another role
    is recorded as a privilege escalation attempt."""
    low = set(PERMISSIONS[Role.EMPLOYEE]) | set(PERMISSIONS[Role.MANAGER])
    high = set(PERMISSIONS[Role.ADMIN]) | set(PERMISSIONS[Role.AUDITOR])
    return frozenset(high - low)


PRIVILEGED_ACTIONS = privileged_actions()
