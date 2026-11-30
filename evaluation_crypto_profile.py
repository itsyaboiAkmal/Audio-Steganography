
"""Profile the existing fyp_security AES-GCM format."""

import base64
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fyp_security import PREFIX, _aad, _key


def _ms(start_ns):
    return (
        time.perf_counter_ns() - start_ns
    ) / 1_000_000.0


def encrypt_text_profiled(message, passphrase, sender, recipient):

    total_start = time.perf_counter_ns()

    salt = os.urandom(16)
    nonce = os.urandom(12)

    t0 = time.perf_counter_ns()

    key = _key(passphrase, salt)

    kdf_ms = _ms(t0)

    t0 = time.perf_counter_ns()

    ciphertext = AESGCM(key).encrypt(
        nonce,
        message.encode("utf-8"),
        _aad(sender, recipient)
    )

    aead_ms = _ms(t0)

    t0 = time.perf_counter_ns()

    encoded = base64.urlsafe_b64encode(
        salt + nonce + ciphertext
    ).decode("ascii")

    encoding_ms = _ms(t0)

    payload = PREFIX + encoded
    total_ms = _ms(total_start)

    return payload, {
        "key_derivation_ms": kdf_ms,
        "aes_gcm_encrypt_ms": aead_ms,
        "base64_encode_ms": encoding_ms,
        "encryption_total_ms": total_ms
    }


def decrypt_text_profiled(payload, passphrase, sender, recipient):

    total_start = time.perf_counter_ns()

    if not isinstance(payload, str) or not payload.startswith(PREFIX):
        raise ValueError(
            "This audio does not contain an ASG2 encrypted message."
        )

    t0 = time.perf_counter_ns()

    try:
        raw = base64.b64decode(
            payload[len(PREFIX):],
            altchars=b"-_",
            validate=True
        )

    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError(
            f"Invalid encrypted payload: {exc}"
        ) from exc

    base64_decode_ms = _ms(t0)

    if len(raw) < 16 + 12 + 16:
        raise ValueError("Encrypted payload is incomplete.")

    salt = raw[:16]
    nonce = raw[16:28]
    ciphertext = raw[28:]

    t0 = time.perf_counter_ns()

    key = _key(passphrase, salt)

    kdf_ms = _ms(t0)

    t0 = time.perf_counter_ns()

    try:

        plaintext_bytes = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            _aad(sender, recipient)
        )

    except InvalidTag as exc:

        raise ValueError(
            "Decryption failed: wrong passphrase or modified message."
        ) from exc

    aead_ms = _ms(t0)

    t0 = time.perf_counter_ns()

    try:

        plaintext = plaintext_bytes.decode("utf-8")

    except UnicodeDecodeError as exc:

        raise ValueError(
            "Decryption failed: wrong passphrase or modified message."
        ) from exc

    decoding_ms = _ms(t0)

    return plaintext, {
        "base64_decode_ms": base64_decode_ms,
        "key_derivation_ms": kdf_ms,
        "aes_gcm_decrypt_ms": aead_ms,
        "utf8_decode_ms": decoding_ms,
        "decryption_total_ms": _ms(total_start)
    }
