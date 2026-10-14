"""Field-level encryption + record signatures + key loading.

Keys are NOT in the code or the DB. They are read once at startup from
environment variables (loaded from .env, which is git-ignored):

  DATA_ENCRYPTION_KEY   base64, exactly 32 bytes  -> AES-256-GCM (confidentiality + integrity)
  RECORD_HMAC_KEY       base64, >= 32 bytes       -> HMAC-SHA256 over the whole row

Two separate keys: compromise of one does not break the other.
Generate them with:  python -m scripts.gen_keys --write

Ciphertext format:  "v1:" + base64(nonce(12) || ciphertext || tag(16))
The "v1" prefix is the key version, which leaves room for key rotation.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_VERSION = "v1"


class CryptoError(Exception):
    """Raised when data cannot be decrypted/verified. Never carries plaintext."""


def _b64key(name: str, value: str | None, min_len: int, exact: bool) -> bytes:
    """Decode and length-check a base64 key from the environment; raise RuntimeError with a clear message otherwise."""
    if not value:
        raise RuntimeError(f"{name} is not set. Run: python -m scripts.gen_keys --write")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise RuntimeError(f"{name} is not valid base64.") from None
    if (exact and len(raw) != min_len) or (not exact and len(raw) < min_len):
        raise RuntimeError(f"{name} has the wrong length ({len(raw)} bytes, need {'exactly ' if exact else '>= '}{min_len}).")
    return raw


class CryptoService:
    """AES-256-GCM encryption plus HMAC-SHA256 signing, using two separate keys loaded at startup."""
    def __init__(self, enc_key_b64: str | None, hmac_key_b64: str | None):
        """Validate both keys (length, base64, must differ) and prepare the AES-GCM cipher."""
        self._enc_key = _b64key("DATA_ENCRYPTION_KEY", enc_key_b64, 32, exact=True)
        self._hmac_key = _b64key("RECORD_HMAC_KEY", hmac_key_b64, 32, exact=False)
        if self._enc_key == self._hmac_key:
            raise RuntimeError("DATA_ENCRYPTION_KEY and RECORD_HMAC_KEY must be different keys.")
        self._aes = AESGCM(self._enc_key)

    # ---- encryption -------------------------------------------------------
    def encrypt(self, plaintext: str, aad: str) -> str:
        """`aad` binds the ciphertext to its context (field + patient) so it cannot
        be copied to another row/field and still decrypt."""
        nonce = os.urandom(12)  # fresh random nonce for every encryption
        ct = self._aes.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        return f"{KEY_VERSION}:{base64.b64encode(nonce + ct).decode('ascii')}"

    def decrypt(self, token: str, aad: str) -> str:
        """Decrypt a 'v1:' token. `aad` must match the one used to encrypt; any failure raises CryptoError (never leaks plaintext)."""
        try:
            version, _, body = token.partition(":")
            if version != KEY_VERSION:
                raise CryptoError("unknown key version")
            blob = base64.b64decode(body, validate=True)
            nonce, ct = blob[:12], blob[12:]
            return self._aes.decrypt(nonce, ct, aad.encode("utf-8")).decode("utf-8")
        except (InvalidTag, binascii.Error, ValueError, UnicodeDecodeError):
            raise CryptoError("decryption failed") from None

    # ---- signatures -------------------------------------------------------
    @staticmethod
    def _canonical(fields: list) -> bytes:
        # JSON list = unambiguous encoding (no field-boundary confusion).
        """Unambiguous JSON encoding of a field list, used as HMAC input."""
        return json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def sign(self, fields: list) -> str:
        """HMAC-SHA256 (hex) over the canonical encoding of `fields`."""
        return hmac.new(self._hmac_key, self._canonical(fields), hashlib.sha256).hexdigest()

    def verify(self, fields: list, signature: str) -> bool:
        """Constant-time check of a signature against `fields`."""
        return hmac.compare_digest(self.sign(fields), signature or "")


def load_crypto(config) -> CryptoService:
    """Build a CryptoService from app config."""
    return CryptoService(config.get("DATA_ENCRYPTION_KEY"), config.get("RECORD_HMAC_KEY"))
