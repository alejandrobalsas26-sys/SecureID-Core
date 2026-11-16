"""Outbound mail. 'smtp' (Mailpit in the lab) or 'memory' (tests). Never logs bodies."""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from app.core.config import get_settings

log = logging.getLogger("secureid.mail")
OUTBOX: list[EmailMessage] = []  # memory backend (tests only)


def send_mail(to: str, subject: str, body: str) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.MAIL_FROM
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    if s.MAIL_BACKEND == "memory":
        OUTBOX.append(msg)
        return
    try:
        with smtplib.SMTP(s.SMTP_HOST, s.SMTP_PORT, timeout=5) as smtp:
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException):
        log.error("mail delivery failed (subject=%s)", subject)
