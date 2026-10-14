"""Generate the secrets the app needs.

    python -m scripts.gen_keys            # just print them
    python -m scripts.gen_keys --write    # append any MISSING ones to .env (never overwrites)

KEEP .env OUT OF GIT (it is in .gitignore). Losing DATA_ENCRYPTION_KEY means losing
every encrypted record, so back it up somewhere safe and separate from the database.
"""
import base64
import re
import secrets
import sys
from pathlib import Path

ENV = Path(".env")


def new_values() -> dict[str, str]:
    """Fresh random SECRET_KEY, DATA_ENCRYPTION_KEY and RECORD_HMAC_KEY."""
    b64 = lambda n: base64.b64encode(secrets.token_bytes(n)).decode()  # noqa: E731
    return {"SECRET_KEY": secrets.token_urlsafe(48), "DATA_ENCRYPTION_KEY": b64(32), "RECORD_HMAC_KEY": b64(32)}


def main() -> None:
    """Print the keys, or with --write append only the missing ones to .env."""
    values = new_values()
    if "--write" not in sys.argv:
        for k, v in values.items():
            print(f"{k}={v}")
        return
    text = ENV.read_text(encoding="utf-8") if ENV.exists() else ""
    added = []
    for k, v in values.items():
        m = re.search(rf"^{k}=(.*)$", text, re.M)
        current = m.group(1).strip() if m else ""
        if current and current not in ("local-development-key", "change-me"):
            continue  # already set: never overwrite (would make old data undecryptable)
        text = re.sub(rf"^{k}=.*\n?", "", text, flags=re.M)
        text = text.rstrip("\n") + f"\n{k}={v}\n"
        added.append(k)
    ENV.write_text(text, encoding="utf-8")
    print("Added to .env:", ", ".join(added) if added else "nothing (all keys already set)")


if __name__ == "__main__":
    main()
