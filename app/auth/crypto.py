"""AES-256-GCM envelope for secrets at rest (TOTP seeds).

Layout: version(1) || nonce(12) || ciphertext+tag. AAD binds the ciphertext to
its owner (user_id), so a secret copied to another row will not decrypt.
"""
from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = b"\x01"


class CryptoError(Exception):
    pass


def _key_from_b64(key_b64: str) -> bytes:
    padded = key_b64 + "=" * (-len(key_b64) % 4)
    key = base64.urlsafe_b64decode(padded)
    if len(key) != 32:
        raise CryptoError("MFA_ENCRYPTION_KEY debe decodificar a 32 bytes")
    return key


class SecretBox:
    def __init__(self, key_b64: str) -> None:
        self._aead = AESGCM(_key_from_b64(key_b64))

    def encrypt(self, plaintext: str, aad: str) -> bytes:
        nonce = os.urandom(12)
        return _VERSION + nonce + self._aead.encrypt(nonce, plaintext.encode(), aad.encode())

    def decrypt(self, blob: bytes, aad: str) -> str:
        if not blob or blob[:1] != _VERSION or len(blob) < 1 + 12 + 16:
            raise CryptoError("Formato de secreto cifrado inválido")
        try:
            return self._aead.decrypt(blob[1:13], blob[13:], aad.encode()).decode()
        except Exception as exc:  # InvalidTag
            raise CryptoError("No se pudo descifrar el secreto") from exc
