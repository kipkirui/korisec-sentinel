"""Transactional email for KoriSec Cloud via local Postfix."""

from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage
from email.utils import formataddr
from html import escape

logger = logging.getLogger("korisec.mail")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def app_base_url() -> str:
    return _env("APP_BASE_URL", "https://app.korisec.com").rstrip("/")


def _smtp_settings() -> dict:
    user = _env("SMTP_USER", "noreply@korisec.com")
    return {
        "host": _env("SMTP_HOST", "127.0.0.1"),
        "port": int(_env("SMTP_PORT", "587") or "587"),
        "user": user,
        "password": _env("SMTP_PASS"),
        "from_email": _env("SMTP_FROM", user) or user,
        "from_name": _env("SMTP_FROM_NAME", "KoriSec"),
        "tls": _env("SMTP_TLS", "starttls").lower(),
    }


def send_email(*, to: str, subject: str, text_body: str, html_body: str | None = None) -> None:
    cfg = _smtp_settings()
    if not cfg["password"]:
        raise RuntimeError("SMTP_PASS is not configured")
    msg = EmailMessage()
    msg["From"] = formataddr((cfg["from_name"], cfg["from_email"]))
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=30) as smtp:
        smtp.ehlo()
        if cfg["tls"] == "starttls":
            smtp.starttls()
            smtp.ehlo()
        smtp.login(cfg["user"], cfg["password"])
        smtp.send_message(msg)
    logger.info("mail sent to %s subject=%s", to, subject)


def _button(label: str, href: str) -> str:
    return (
        f'<a href="{escape(href, quote=True)}" style="display:inline-block;padding:12px 18px;'
        'background:#111111;color:#ffffff;text-decoration:none;border-radius:10px;'
        f'font-weight:700">{escape(label)}</a>'
    )


def send_verification_email(*, to: str, token: str) -> None:
    link = f"{app_base_url()}/auth/verify-email.html?token={token}"
    subject = "Verify your KoriSec email"
    text = (
        "Welcome to KoriSec Cloud.\n\n"
        "Confirm your email by opening this link:\n"
        f"{link}\n\n"
        "If you did not create an account, you can ignore this message.\n"
    )
    html = (
        "<p>Welcome to KoriSec Cloud.</p>"
        "<p>Confirm your email to activate your account.</p>"
        f"<p>{_button('Verify email', link)}</p>"
        f'<p style="word-break:break-all">{escape(link)}</p>'
    )
    send_email(to=to, subject=subject, text_body=text, html_body=html)


def send_password_reset_email(*, to: str, token: str) -> None:
    link = f"{app_base_url()}/auth/reset-password.html?token={token}"
    subject = "Reset your KoriSec password"
    text = (
        "We received a request to reset your KoriSec password.\n\n"
        f"Open this link to choose a new password:\n{link}\n\n"
        "This link expires in 1 hour. If you did not request a reset, ignore this email.\n"
    )
    html = (
        "<p>We received a request to reset your KoriSec password.</p>"
        f"<p>{_button('Choose new password', link)}</p>"
        f'<p style="word-break:break-all">{escape(link)}</p>'
        "<p>This link expires in 1 hour. If you did not request a reset, ignore this email.</p>"
    )
    send_email(to=to, subject=subject, text_body=text, html_body=html)
