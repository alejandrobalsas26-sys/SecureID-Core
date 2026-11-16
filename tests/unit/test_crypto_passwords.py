import uuid

import pytest

from app.auth import passwords, totp
from app.auth.crypto import CryptoError


def test_argon2id_format_and_unique_salt():
    h1, h2 = passwords.hash_password("Correct-Horse-9"), passwords.hash_password("Correct-Horse-9")
    assert h1.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    assert h1 != h2  # unique salts
    assert passwords.verify_password(h1, "Correct-Horse-9")
    assert not passwords.verify_password(h1, "correct-horse-9")


def test_verify_unknown_user_is_false():
    assert not passwords.verify_password(None, "secureid-dummy-password-for-timing")


@pytest.mark.parametrize("pw,bad", [("short", True), ("x" * 129, True), ("password1234", True),
                                    ("aaaaaaaaaaaaaa", True), ("ana@t.lab", True), ("Un-Buen-Pass-2026", False)])
def test_password_policy(pw, bad):
    assert (passwords.password_policy_violation(pw, "ana@t.lab") is not None) is bad


def test_totp_secret_encryption_roundtrip_and_aad_binding():
    uid, other = uuid.uuid4(), uuid.uuid4()
    blob = totp.encrypt_secret("JBSWY3DPEHPK3PXP", uid)
    assert b"JBSWY3DP" not in blob
    assert totp.decrypt_secret(blob, uid) == "JBSWY3DPEHPK3PXP"
    with pytest.raises(CryptoError):
        totp.decrypt_secret(blob, other)  # copied to another user's row
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(CryptoError):
        totp.decrypt_secret(tampered, uid)


def test_totp_matching_window():
    import pyotp
    s = totp.new_secret()
    now = 1_800_000_000
    assert totp.matching_step(s, pyotp.TOTP(s).at(now), now) == now // 30
    assert totp.matching_step(s, pyotp.TOTP(s).at(now - 30), now) == now // 30 - 1
    assert totp.matching_step(s, pyotp.TOTP(s).at(now - 90), now) is None
    assert totp.matching_step(s, "abc123", now) is None
