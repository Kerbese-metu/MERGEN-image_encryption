import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b"LEARN001"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 4
PBKDF2_ITERATIONS = 600_000
MAX_PLAINTEXT_BYTES = 10 * 1024 * 1024


class LearningCryptoError(ValueError):
    """An invalid key, plaintext, or encrypted container."""


class WrongKeyError(LearningCryptoError):
    """The key does not authenticate this encrypted container."""


def _validate_passphrase(passphrase):
    if len(passphrase) < 12:
        raise LearningCryptoError(
            "Use a passphrase with at least 12 characters."
        )
    if len(passphrase) > 1024:
        raise LearningCryptoError(
            "Passphrases must be 1024 characters or shorter."
        )


def _derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(
        algorithm=SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _read_container_size(container):
    if len(container) < HEADER_SIZE + TAG_SIZE:
        raise LearningCryptoError(
            "This container is too small to be a learning container."
        )
    if container[:len(MAGIC)] != MAGIC:
        raise LearningCryptoError("This is not a learning container.")

    ciphertext_size = struct.unpack_from(
        ">I", container, len(MAGIC) + SALT_SIZE + NONCE_SIZE
    )[0]
    if ciphertext_size < TAG_SIZE:
        raise LearningCryptoError("The container header is invalid.")

    container_size = HEADER_SIZE + ciphertext_size
    if container_size > MAX_PLAINTEXT_BYTES + HEADER_SIZE + TAG_SIZE:
        raise LearningCryptoError(
            "The container is larger than this learning module supports."
        )
    if len(container) != container_size:
        raise LearningCryptoError(
            "The container is incomplete or has been modified."
        )
    return container_size


def encrypt(plaintext, passphrase):
    _validate_passphrase(passphrase)
    if not plaintext:
        raise LearningCryptoError("The plaintext is empty.")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise LearningCryptoError(
            "Plaintext must be 10 MB or smaller."
        )

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = (
        MAGIC
        + salt
        + nonce
        + struct.pack(">I", len(plaintext) + TAG_SIZE)
    )
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt(container, passphrase):
    _validate_passphrase(passphrase)
    _read_container_size(container)

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_SIZE
    header = container[:HEADER_SIZE]
    salt = container[salt_start:nonce_start]
    nonce = container[nonce_start:nonce_start + NONCE_SIZE]
    ciphertext = container[HEADER_SIZE:]
    key = _derive_key(passphrase, salt)

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise WrongKeyError(
            "The key is incorrect, or the container was changed."
        ) from None
