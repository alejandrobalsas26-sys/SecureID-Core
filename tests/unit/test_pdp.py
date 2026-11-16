"""PDP unit tests: full access-control matrix + ABAC/MFA rules + fail-closed."""
import ipaddress
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from app.policies.model import Action, Obligation, Role, Scope
from app.policies.pdp import Environment, PolicyConfig, Subject, decide, ip_allowed, within_working_hours

CFG = PolicyConfig(
    tz=ZoneInfo("America/Panama"), work_start_minutes=7 * 60, work_end_minutes=18 * 60,
    work_days=frozenset(range(7)),
    admin_networks=(ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128"),
                    ipaddress.ip_network("172.16.0.0/12")),
    require_mfa_for_privileged=True,
)
IN_HOURS = datetime(2026, 11, 18, 15, 0, tzinfo=timezone.utc)   # 10:00 Panamá
GOOD_ENV = Environment(now=IN_HOURS, client_ip="127.0.0.1", amr=("pwd", "mfa"))


def subj(role: Role) -> Subject:
    return Subject(id=uuid.uuid4(), email=f"{role.value}@t", role=role, department_id=uuid.uuid4())


S, O = Scope, Obligation
# Expected matrix = docs/security-policy/access-control-model.md §3 (None = denied)
EXPECTED = {
    Action.PROFILE_READ:      {Role.ADMIN: S.SELF, Role.MANAGER: S.SELF, Role.EMPLOYEE: S.SELF, Role.AUDITOR: S.SELF},
    Action.PROFILE_UPDATE:    {Role.ADMIN: S.SELF, Role.MANAGER: S.SELF, Role.EMPLOYEE: S.SELF, Role.AUDITOR: S.SELF},
    Action.PASSWORD_CHANGE:   {Role.ADMIN: S.SELF, Role.MANAGER: S.SELF, Role.EMPLOYEE: S.SELF, Role.AUDITOR: S.SELF},
    Action.MFA_MANAGE:        {Role.ADMIN: S.SELF, Role.MANAGER: S.SELF, Role.EMPLOYEE: S.SELF, Role.AUDITOR: S.SELF},
    Action.SESSION_REVOKE:    {Role.ADMIN: S.SELF, Role.MANAGER: S.SELF, Role.EMPLOYEE: S.SELF, Role.AUDITOR: S.SELF},
    Action.DEPARTMENT_READ:   {Role.ADMIN: S.ANY, Role.MANAGER: S.ANY, Role.EMPLOYEE: S.ANY, Role.AUDITOR: S.ANY},
    Action.DEPARTMENT_CREATE: {Role.ADMIN: S.ANY, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.EXPENSE_CREATE:    {Role.ADMIN: None, Role.MANAGER: S.OWN, Role.EMPLOYEE: S.OWN, Role.AUDITOR: None},
    Action.EXPENSE_READ:      {Role.ADMIN: None, Role.MANAGER: S.DEPARTMENT, Role.EMPLOYEE: S.OWN, Role.AUDITOR: S.ANY},
    Action.EXPENSE_UPDATE:    {Role.ADMIN: None, Role.MANAGER: S.OWN, Role.EMPLOYEE: S.OWN, Role.AUDITOR: None},
    Action.EXPENSE_DELETE:    {Role.ADMIN: None, Role.MANAGER: S.OWN, Role.EMPLOYEE: S.OWN, Role.AUDITOR: None},
    Action.EXPENSE_REVIEW:    {Role.ADMIN: None, Role.MANAGER: S.DEPARTMENT, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.USER_READ:         {Role.ADMIN: S.ANY, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.USER_UPDATE:       {Role.ADMIN: S.ANY, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.USER_REVOKE_SESSIONS: {Role.ADMIN: S.ANY, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.USER_UNLOCK:       {Role.ADMIN: S.ANY, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: None},
    Action.AUDIT_READ:        {Role.ADMIN: None, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: S.ANY},
    Action.AUDIT_VERIFY:      {Role.ADMIN: None, Role.MANAGER: None, Role.EMPLOYEE: None, Role.AUDITOR: S.ANY},
}


def test_matrix_covers_every_action():
    assert set(EXPECTED) == set(Action)


@pytest.mark.parametrize("action", list(Action))
@pytest.mark.parametrize("role", list(Role))
def test_policy_matrix_cell(action, role):
    d = decide(subj(role), action.value, GOOD_ENV, CFG)
    expected = EXPECTED[action][role]
    if expected is None:
        assert not d.allow and d.reason == "rbac_denied" and d.escalation_attempt
    else:
        assert d.allow, d
        assert d.scope is expected


def test_obligations():
    assert decide(subj(Role.MANAGER), "expense:review", GOOD_ENV, CFG).obligations == {O.EXCLUDE_OWN}
    assert decide(subj(Role.ADMIN), "user:update", GOOD_ENV, CFG).obligations == {O.EXCLUDE_SELF}


def test_unknown_action_denied():
    d = decide(subj(Role.ADMIN), "root:everything", GOOD_ENV, CFG)
    assert not d.allow and d.reason == "unknown_action"


def test_pdp_fails_closed_on_internal_error():
    bad = Subject(id=uuid.uuid4(), email="x", role="superadmin", department_id=None)  # type: ignore[arg-type]
    assert not decide(bad, "profile:read", GOOD_ENV, CFG).allow


# ---------------------------------------------------------------- ABAC-01 --
def _local(h, m):  # Panama is UTC-5 all year
    return datetime(2026, 11, 18, h, m, tzinfo=ZoneInfo("America/Panama"))


@pytest.mark.parametrize("h,m,ok", [(6, 59, False), (7, 0, True), (12, 0, True), (17, 59, True), (18, 0, False), (23, 0, False)])
def test_working_hours_boundaries(h, m, ok):
    assert within_working_hours(_local(h, m), CFG) is ok
    env = Environment(now=_local(h, m).astimezone(timezone.utc), client_ip="127.0.0.1", amr=("pwd", "mfa"))
    d = decide(subj(Role.EMPLOYEE), "expense:create", env, CFG)
    assert d.allow is ok
    if not ok:
        assert d.rule == "ABAC-01"


def test_working_hours_uses_configured_timezone_not_utc():
    # 13:00 UTC = 08:00 Panamá (allowed) — 12:00 UTC would be 07:00 local (allowed), 11:59 UTC = 06:59 (denied)
    assert within_working_hours(datetime(2026, 11, 18, 13, 0, tzinfo=timezone.utc), CFG)
    assert not within_working_hours(datetime(2026, 11, 18, 11, 59, tzinfo=timezone.utc), CFG)


def test_naive_datetime_treated_as_utc():
    assert not within_working_hours(datetime(2026, 11, 18, 11, 0), CFG)  # 06:00 local


def test_work_days_restriction():
    cfg = PolicyConfig(**{**CFG.__dict__, "work_days": frozenset(range(5))})
    saturday = datetime(2026, 11, 21, 15, 0, tzinfo=timezone.utc)
    assert not within_working_hours(saturday, cfg)


def test_reads_not_restricted_by_hours():
    env = Environment(now=_local(23, 0).astimezone(timezone.utc), client_ip="127.0.0.1", amr=("pwd",))
    assert decide(subj(Role.EMPLOYEE), "expense:read", env, CFG).allow


def test_incident_response_not_restricted_by_hours():
    env = Environment(now=_local(3, 0).astimezone(timezone.utc), client_ip="127.0.0.1", amr=("pwd", "mfa"))
    assert decide(subj(Role.ADMIN), "user:revoke_sessions", env, CFG).allow
    assert not decide(subj(Role.ADMIN), "user:update", env, CFG).allow


# ---------------------------------------------------------------- ABAC-02 --
@pytest.mark.parametrize("ip,ok", [
    ("127.0.0.1", True), ("::1", True), ("172.18.0.1", True), ("::ffff:127.0.0.1", True),
    ("192.168.1.50", False), ("10.0.0.5", False), ("8.8.8.8", False), ("", False), (None, False), ("not-an-ip", False),
])
def test_ip_allowlist(ip, ok):
    assert ip_allowed(ip, CFG) is ok


def test_admin_from_lan_denied_by_abac02():
    env = Environment(now=IN_HOURS, client_ip="192.168.1.50", amr=("pwd", "mfa"))
    d = decide(subj(Role.ADMIN), "user:read", env, CFG)
    assert not d.allow and d.rule == "ABAC-02"
    d = decide(subj(Role.AUDITOR), "audit:read", env, CFG)
    assert not d.allow and d.rule == "ABAC-02"


def test_business_actions_not_ip_restricted():
    env = Environment(now=IN_HOURS, client_ip="192.168.1.50", amr=("pwd",))
    assert decide(subj(Role.EMPLOYEE), "expense:create", env, CFG).allow


# ------------------------------------------------------------------ MFA-01 --
def test_privileged_requires_mfa():
    env = Environment(now=IN_HOURS, client_ip="127.0.0.1", amr=("pwd",))
    for role, action in [(Role.ADMIN, "user:read"), (Role.AUDITOR, "audit:read")]:
        d = decide(subj(role), action, env, CFG)
        assert not d.allow and d.rule == "MFA-01"


def test_mfa_rule_can_be_disabled():
    cfg = PolicyConfig(**{**CFG.__dict__, "require_mfa_for_privileged": False})
    env = Environment(now=IN_HOURS, client_ip="127.0.0.1", amr=("pwd",))
    assert decide(subj(Role.AUDITOR), "audit:read", env, cfg).allow


def test_rbac_evaluated_before_abac():
    """An employee asking for audit:read must be flagged as escalation, not as an ABAC miss."""
    env = Environment(now=IN_HOURS, client_ip="192.168.1.50", amr=())
    d = decide(subj(Role.EMPLOYEE), "audit:read", env, CFG)
    assert d.reason == "rbac_denied" and d.escalation_attempt and d.privileged
