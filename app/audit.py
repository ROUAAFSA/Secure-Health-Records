"""Audit logging: who did what, to which resource, with what outcome.

- Written to the append-only `audit_logs` table (hr_app can INSERT but not UPDATE/DELETE)
  and to logs/audit.log.
- Uses its OWN DB session/transaction, so a 'denied' entry is kept even if the
  request's own transaction is rolled back.
- Never put passwords, diagnosis text or other PHI in `detail`.
"""
import logging
import re

from flask import current_app, has_request_context, request
from flask_login import current_user

from .database import get_db
from .models import AuditLog

_log = logging.getLogger("shr.audit")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value, limit: int) -> str | None:
    if value is None:
        return None
    # strip control chars (CR/LF) -> prevents log injection / forged log lines
    return _CTRL.sub(" ", str(value))[:limit]


def log(action: str, outcome: str = "success", *, resource_type: str | None = None,
        resource_id=None, detail: str | None = None, user_id: int | None = None,
        role: str | None = None) -> None:
    ip = request.remote_addr if has_request_context() else None
    if user_id is None and has_request_context() and current_user and current_user.is_authenticated:
        user_id, role = current_user.id, current_user.role_name
    entry = AuditLog(
        user_id=user_id, role=_clean(role, 10), action=_clean(action, 40), outcome=outcome,
        resource_type=_clean(resource_type, 30), resource_id=_clean(resource_id, 40),
        ip=_clean(ip, 45), detail=_clean(detail, 255),
    )
    _log.info("user=%s role=%s action=%s outcome=%s res=%s/%s ip=%s detail=%s",
              entry.user_id, entry.role, entry.action, entry.outcome,
              entry.resource_type, entry.resource_id, entry.ip, entry.detail)
    try:
        with get_db() as db:
            db.add(entry)
            db.commit()
    except Exception:  # never let logging break the request, but never fail silently either
        current_app.logger.exception("AUDIT WRITE FAILED action=%s", action)
