"""Role-based access control matrix (synopsis Module 1)."""
from __future__ import annotations

PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "analyst": {
        "dashboard:read", "assets:read", "assets:write", "findings:read", "findings:write", "findings:override",
        "scans:read", "scans:upload", "intel:read", "intel:sync", "remediation:read", "remediation:approve",
        "remediation:update", "risk_acceptance:request", "reports:read", "ml:read", "sla:read", "audit:read",
        "notifications:read", "anomaly:read", "anomaly:run",
    },
    "developer": {
        "dashboard:read", "assets:read", "findings:read", "scans:read", "scans:upload", "intel:read",
        "remediation:read", "remediation:update", "risk_acceptance:request", "ml:read", "sla:read",
        "notifications:read",
    },
    "auditor": {
        "dashboard:read", "assets:read", "findings:read", "scans:read", "intel:read", "remediation:read",
        "reports:read", "ml:read", "sla:read", "audit:read", "users:read", "config:read", "anomaly:read",
    },
    "executive": {"dashboard:read", "reports:read", "sla:read", "ml:read"},
}
# Developers only see assets they own (or assets of their team).
SCOPED_ROLES = {"developer"}
API_KEY_SCOPES = {"scans:upload", "scans:read", "findings:read", "gate:check"}


def has_permission(role: str, permission: str) -> bool:
    perms = PERMISSIONS.get(role, set())
    return "*" in perms or permission in perms
