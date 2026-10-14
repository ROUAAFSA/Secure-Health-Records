"""Server-side session control.

The Flask cookie is signed but lives in the browser, so on its own it cannot be
revoked or time out reliably. We therefore keep a row per login in `user_sessions`:
 - 5-minute INACTIVITY timeout is enforced here, on the server, on every request
 - logout / password change / account disable revoke rows -> a stolen cookie dies
 - a brand-new random id is issued at every login -> session fixation fails
"""
import hashlib
import secrets
from datetime import timedelta

from flask import current_app, request, session as flask_session
from sqlalchemy import select, update

from .models import UserSession, utcnow


def _h(raw: str) -> str:
    """SHA-256 hex of a raw session id (only the hash is stored)."""
    return hashlib.sha256(raw.encode()).hexdigest()


def start(db, user_id: int) -> None:
    """Issue a new random session id, store its hash in user_sessions, put the raw id in the cookie."""
    raw = secrets.token_urlsafe(32)
    now = utcnow()
    db.add(UserSession(user_id=user_id, token_hash=_h(raw), created_at=now, last_active=now, ip=request.remote_addr))
    flask_session["sid"] = raw
    flask_session.permanent = True


def validate_and_touch(db, user_id: int) -> str:
    """Returns 'ok', 'timeout' or 'invalid'."""
    raw = flask_session.get("sid")
    if not raw:
        return "invalid"
    row = db.scalar(select(UserSession).where(UserSession.token_hash == _h(raw)))
    if row is None or row.revoked or row.user_id != user_id:
        return "invalid"
    now = utcnow()
    limit = timedelta(seconds=current_app.config["INACTIVITY_TIMEOUT_SECONDS"])
    if now - row.last_active > limit:
        row.revoked = True
        db.commit()
        return "timeout"
    row.last_active = now
    db.commit()
    return "ok"


def revoke_current(db) -> None:
    """Revoke the current browser session."""
    raw = flask_session.get("sid")
    if raw:
        db.execute(update(UserSession).where(UserSession.token_hash == _h(raw)).values(revoked=True))
        db.commit()


def revoke_all(db, user_id: int, keep_current: bool = False) -> None:
    """Revoke all of a user's sessions, optionally keeping the current one."""
    stmt = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked.is_(False))
    raw = flask_session.get("sid")
    if keep_current and raw:
        stmt = stmt.where(UserSession.token_hash != _h(raw))
    db.execute(stmt.values(revoked=True))
    db.commit()
