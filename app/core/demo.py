"""Synthetic lab accounts (scripts/seed.py) and their neutralisation in hardened deployments (SEC-08)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.models.token import RefreshToken
from app.models.user import User

DEMO_DOMAIN = "secureid.lab"


def _is_demo():
    return User.email.like(f"%@{DEMO_DOMAIN}")


def is_reserved_demo_email(email: str) -> bool:
    """Same predicate as the SQL guard above, applied to the exact string that would be STORED.

    Callers pass the address after schema normalisation (email-validator: IDNA/NFKC on the
    domain, then lower()). Checking the stored form — not the raw input — means no Unicode,
    case or whitespace variant can be stored that the SEC-08 startup guard would count while
    this check missed it (VM-AUDIT F-01)."""
    return email.lower().endswith("@" + DEMO_DOMAIN)


def disable_demo_accounts(db: Session) -> int:
    now = datetime.now(timezone.utc)
    ids = [r[0] for r in db.execute(select(User.id).where(_is_demo(), User.is_active.is_(True)))]
    if ids:
        db.execute(update(User).where(User.id.in_(ids)).values(is_active=False, tokens_valid_after=now))
        db.execute(update(RefreshToken).where(RefreshToken.user_id.in_(ids), RefreshToken.revoked_at.is_(None))
                   .values(revoked_at=now))
    return len(ids)


def active_demo_accounts(db: Session) -> int:
    return int(db.execute(select(func.count()).select_from(User).where(_is_demo(), User.is_active.is_(True))).scalar_one())
