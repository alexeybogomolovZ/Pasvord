"""Shared Argon2id and AES-256-GCM primitives for the vault backends.

The console prototype and Telegram service use this module so the deployed
bot and the first local version have one versioned cryptographic policy. The
Telegram storage format remains unchanged.
"""

from __future__ import annotations

import base64
import secrets

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KDF_ALGORITHM = "argon2id"
KDF_VERSION = 19
KDF_MEMORY_KIB = 64 * 1024
KDF_ITERATIONS = 3
KDF_PARALLELISM = 4
KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
MIN_MASTER_LENGTH = 12
MAX_MASTER_LENGTH = 128


class CryptoError(Exception):
    """Invalid or unauthenticated encrypted data."""


def validate_master(value: str) -> None:
    if not isinstance(value, str) or not MIN_MASTER_LENGTH <= len(value) <= MAX_MASTER_LENGTH:
        raise ValueError(
            f"Мастер-пароль должен содержать от {MIN_MASTER_LENGTH} до "
            f"{MAX_MASTER_LENGTH} символов."
        )
    if any(ord(char) < 32 for char in value):
        raise ValueError("В мастер-пароле не должно быть управляющих символов.")


def derive_key(master: str, salt: bytes) -> bytes:
    validate_master(master)
    if len(salt) != SALT_SIZE:
        raise CryptoError("Некорректная соль хранилища.")
    return hash_secret_raw(
        secret=master.encode("utf-8"),
        salt=salt,
        time_cost=KDF_ITERATIONS,
        memory_cost=KDF_MEMORY_KIB,
        parallelism=KDF_PARALLELISM,
        hash_len=KEY_SIZE,
        type=Type.ID,
        version=KDF_VERSION,
    )


def seal(key: bytes, plaintext: bytes, associated: bytes, nonce: bytes | None = None) -> bytes:
    if len(key) != KEY_SIZE:
        raise CryptoError("Некорректный ключ AES-GCM.")
    nonce = secrets.token_bytes(NONCE_SIZE) if nonce is None else bytes(nonce)
    if len(nonce) != NONCE_SIZE:
        raise CryptoError("Некорректный nonce AES-GCM.")
    return nonce + AESGCM(bytes(key)).encrypt(nonce, plaintext, associated)


def unseal(key: bytes, blob: bytes, associated: bytes) -> bytes:
    try:
        if len(key) != KEY_SIZE or len(blob) < NONCE_SIZE + GCM_TAG_SIZE:
            raise InvalidTag
        return AESGCM(bytes(key)).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], associated)
    except (InvalidTag, ValueError):
        raise CryptoError("Зашифрованные данные повреждены.") from None


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)
