"""Password policy."""
import re

MIN_LEN, MAX_LEN = 12, 128  # MAX stops giant inputs being fed to the slow hash (DoS)
_COMMON = {
    "password1234", "123456789012", "qwertyuiop12", "welcome12345", "letmein12345",
    "administrator", "password123!", "changeme1234", "iloveyou1234", "passw0rd1234",
}


def validate_password(password: str, username: str = "", email: str = "") -> list[str]:
    """Return a list of policy violations (length, character classes, username/email, common passwords). Empty list = acceptable."""
    errors = []
    if len(password) < MIN_LEN:
        errors.append(f"Password must be at least {MIN_LEN} characters.")
    if len(password) > MAX_LEN:
        errors.append(f"Password must be at most {MAX_LEN} characters.")
    if not re.search(r"[a-z]", password):
        errors.append("Password needs a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password needs an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password needs a digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password needs a symbol.")
    low = password.lower()
    if username and len(username) >= 3 and username.lower() in low:
        errors.append("Password must not contain your username.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in low:
        errors.append("Password must not contain your email name.")
    if low in _COMMON:
        errors.append("Password is too common.")
    return errors
