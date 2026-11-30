"""Message-level encryption for the FYP confidential communication mode.

The passphrase is entered by sender and receiver; it is NEVER sent to the hub.
A unique random salt and nonce are generated for every encrypted message.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PREFIX = "ASG2:"
ITERATIONS = 600_000


def _key(passphrase: str, salt: bytes) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise ValueError("Confidential mode needs a shared passphrase of at least 12 characters.")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32,
        salt=salt, iterations=ITERATIONS,
    ).derive(passphrase.encode("utf-8"))


def _aad(sender: str, recipient: str) -> bytes:
    return f"AudioSteganographyFYP-v6|{sender}|{recipient}".encode("utf-8")


def encrypt_text(message: str, passphrase: str, sender: str, recipient: str) -> str:
    """Return a UTF-8-safe encoded payload for the existing LSB embedder."""
    salt, nonce = os.urandom(16), os.urandom(12)
    ciphertext = AESGCM(_key(passphrase, salt)).encrypt(
        nonce, message.encode("utf-8"), _aad(sender, recipient)
    )
    return PREFIX + base64.urlsafe_b64encode(salt + nonce + ciphertext).decode("ascii")


def decrypt_text(payload: str, passphrase: str, sender: str, recipient: str) -> str:
    if not payload.startswith(PREFIX):
        raise ValueError("This audio does not contain an ASG2 encrypted message.")
    try:
        raw = base64.b64decode(payload[len(PREFIX):], altchars=b"-_", validate=True)
        if len(raw) < 16 + 12 + 16:
            raise ValueError("Encrypted payload is incomplete.")
        salt, nonce, ciphertext = raw[:16], raw[16:28], raw[28:]
        plaintext = AESGCM(_key(passphrase, salt)).decrypt(
            nonce, ciphertext, _aad(sender, recipient)
        )
        return plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise ValueError("Decryption failed: wrong passphrase or modified message.") from exc
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError(f"Invalid encrypted payload: {exc}") from exc
