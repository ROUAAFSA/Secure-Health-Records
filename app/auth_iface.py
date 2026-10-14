"""Single import point for auth helpers used by other modules (current_user, login_required, role_required, current_role)."""

from flask_login import current_user, login_required  # noqa: F401

from .access import current_role, role_required  # noqa: F401

__all__ = ["current_user", "login_required", "role_required", "current_role"]
