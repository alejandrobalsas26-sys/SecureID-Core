"""Server clock (single seam so tests can freeze time; never from client input)."""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
