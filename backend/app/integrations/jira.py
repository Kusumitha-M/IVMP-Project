"""Jira Cloud ticket creation for approved remediations (synopsis Module 8).

Requires JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN and JIRA_PROJECT_KEY in the environment; without them the
integration reports 'not configured' and nothing is sent.
"""
from __future__ import annotations

import httpx

from app.core.config import get_settings
from app.models import Remediation


class JiraNotConfigured(RuntimeError):
    pass


def configured() -> bool:
    s = get_settings()
    return bool(s.jira_base_url and s.jira_email and s.jira_api_token and s.jira_project_key)


def issue_payload(rem: Remediation) -> dict:
    s = get_settings()
    lines = [rem.title, "", f"Action: {rem.command or '-'}", f"Rollback: {rem.rollback or '-'}",
             f"Verification: {rem.verification or '-'}", f"Confidence: {rem.confidence}",
             f"Risk reduction: {rem.risk_reduction}", f"Assets: {', '.join((rem.details or {}).get('assets', []))}",
             f"CVEs: {', '.join((rem.details or {}).get('cves', []))}", "",
             "Created by IVMP after human approval. IVMP does not execute remediation."]
    return {"fields": {
        "project": {"key": s.jira_project_key}, "issuetype": {"name": "Task"}, "summary": rem.title[:250],
        "labels": ["ivmp", f"ivmp-remediation-{rem.id}"],
        "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line or " "}]} for line in lines]},
    }}


def create_issue(rem: Remediation, client: httpx.Client | None = None) -> tuple[str, str]:
    if not configured():
        raise JiraNotConfigured("Jira integration is not configured (set JIRA_* environment variables)")
    s = get_settings()
    own = client is None
    client = client or httpx.Client(timeout=20)
    try:
        r = client.post(f"{s.jira_base_url.rstrip('/')}/rest/api/3/issue", json=issue_payload(rem),
                        auth=(s.jira_email, s.jira_api_token), headers={"Accept": "application/json"})
        r.raise_for_status()
        key = r.json()["key"]
        return key, f"{s.jira_base_url.rstrip('/')}/browse/{key}"
    finally:
        if own:
            client.close()
