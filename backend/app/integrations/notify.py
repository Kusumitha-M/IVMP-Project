"""Notifications (synopsis Module 8): in-app always; e-mail / Slack only when configured via environment variables.

Every notification is persisted with its delivery status, de-duplicated by a key, and never blocks ingestion.
"""
from __future__ import annotations

import hashlib
import logging
import smtplib
from email.message import EmailMessage

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Finding, Notification, ScanImport, User

log = logging.getLogger(__name__)


def _deliver(n: Notification) -> None:
    s = get_settings()
    try:
        if n.channel == "email":
            if not s.smtp_host or not n.recipient:
                n.status, n.error = "skipped", "SMTP not configured"
                return
            msg = EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = s.smtp_from, n.recipient, n.subject
            msg.set_content(n.body)
            with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
                smtp.send_message(msg)
        elif n.channel == "slack":
            if not s.slack_webhook_url:
                n.status, n.error = "skipped", "Slack webhook not configured"
                return
            httpx.post(s.slack_webhook_url, json={"text": f"*{n.subject}*\n{n.body}"}, timeout=10).raise_for_status()
        n.status, n.sent_at = "sent", utcnow()
    except Exception as exc:  # noqa: BLE001
        n.status, n.error = "failed", f"{type(exc).__name__}: {exc}"[:1000]
        log.warning("notification %s via %s failed: %s", n.event, n.channel, exc)


def send(db: Session, tenant_id: int, event: str, subject: str, body: str, *, dedup_key: str | None = None,
         channels: tuple[str, ...] = ("in_app", "email", "slack"), recipients: list[str] | None = None) -> list[Notification]:
    if dedup_key and db.execute(select(Notification.id).where(Notification.tenant_id == tenant_id,
                                                              Notification.dedup_key == dedup_key)).first():
        return []
    out = []
    for ch in channels:
        targets = (recipients or [None]) if ch == "email" else [None]
        for rcpt in targets:
            n = Notification(tenant_id=tenant_id, channel=ch, recipient=rcpt, event=event, subject=subject[:300],
                             body=body, dedup_key=dedup_key, status="pending")
            if ch == "in_app":
                n.status, n.sent_at = "sent", utcnow()
            else:
                _deliver(n)
            db.add(n)
            out.append(n)
    db.flush()
    return out


def _analyst_emails(db: Session, tenant_id: int) -> list[str]:
    return list(db.execute(select(User.email).where(User.tenant_id == tenant_id, User.is_active.is_(True),
                                                    User.role.in_(("admin", "analyst")))).scalars())


def notify_new_criticals(db: Session, tenant_id: int, findings: list[Finding], scan: ScanImport) -> int:
    if not findings:
        return 0
    lines = [f"- {f.cve_id or f.title} on {f.asset.name}: risk {f.risk_score:.1f}" for f in
             sorted(findings, key=lambda x: -x.risk_score)[:20]]
    send(db, tenant_id, "critical_findings", f"{len(findings)} new Critical finding(s) from scan #{scan.id}",
         "\n".join(lines), dedup_key=f"critical:scan:{scan.id}", recipients=_analyst_emails(db, tenant_id))
    return len(findings)


def notify_escalated_criticals(db: Session, tenant_id: int, findings: list[Finding], *, reason: str) -> int:
    """Findings that became Critical without a new scan (asset re-classified, new KEV entry, weight change)."""
    if not findings:
        return 0
    lines = [f"- {f.cve_id or f.title} on {f.asset.name}: risk {f.risk_score:.1f}" for f in
             sorted(findings, key=lambda x: -x.risk_score)[:20]]
    ids = ",".join(str(i) for i in sorted(f.id for f in findings))
    key = "escalated:" + hashlib.sha256(ids.encode()).hexdigest()[:40]
    send(db, tenant_id, "critical_findings", f"{len(findings)} finding(s) became Critical ({reason})",
         "\n".join(lines), dedup_key=key, recipients=_analyst_emails(db, tenant_id))
    return len(findings)


def notify_sla(db: Session, tenant_id: int) -> dict:
    """Daily SLA check: breached and due-within-24h findings (one digest per day)."""
    from datetime import timedelta

    from app.models.findings import OPEN_STATUSES
    now = utcnow()
    rows = list(db.execute(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(OPEN_STATUSES),
                                                 Finding.due_date.is_not(None),
                                                 Finding.due_date <= now + timedelta(hours=24))).scalars())
    breached = [f for f in rows if f.due_date <= now]
    soon = [f for f in rows if f.due_date > now]
    if rows:
        body = "\n".join([f"BREACHED: {f.cve_id or f.title} on {f.asset.name} (due {f.due_date:%Y-%m-%d %H:%M})" for f in breached[:30]]
                         + [f"DUE <24h: {f.cve_id or f.title} on {f.asset.name} (due {f.due_date:%Y-%m-%d %H:%M})" for f in soon[:30]])
        send(db, tenant_id, "sla_digest", f"SLA: {len(breached)} breached, {len(soon)} due within 24h", body,
             dedup_key=f"sla:{now:%Y-%m-%d}", recipients=_analyst_emails(db, tenant_id))
    return {"breached": len(breached), "due_soon": len(soon)}
