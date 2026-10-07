import base64
import secrets

import pytest

from app.crypto import CryptoError, CryptoService


def svc():
    k = lambda: base64.b64encode(secrets.token_bytes(32)).decode()  # noqa: E731
    return CryptoService(k(), k())


def test_roundtrip_and_random_nonce():
    s = svc()
    a, b = s.encrypt("hello", "ctx"), s.encrypt("hello", "ctx")
    assert a != b and s.decrypt(a, "ctx") == "hello"


def test_wrong_context_or_tamper_fails():
    s = svc()
    ct = s.encrypt("hello", "ctx1")
    with pytest.raises(CryptoError):
        s.decrypt(ct, "ctx2")
    flipped = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
    with pytest.raises(CryptoError):
        s.decrypt(flipped, "ctx1")


def test_sign_verify():
    s = svc()
    sig = s.sign([1, 2, "t"])
    assert s.verify([1, 2, "t"], sig) and not s.verify([1, 3, "t"], sig) and not s.verify([1, 2, "t"], "")


def test_bad_keys_rejected():
    with pytest.raises(RuntimeError):
        CryptoService(None, None)
    with pytest.raises(RuntimeError):
        CryptoService(base64.b64encode(b"short").decode(), base64.b64encode(secrets.token_bytes(32)).decode())
    same = base64.b64encode(secrets.token_bytes(32)).decode()
    with pytest.raises(RuntimeError):
        CryptoService(same, same)
