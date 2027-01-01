"""Synthetic storage helper for the pqc-triage sample app."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def seal(plaintext: bytes) -> tuple[bytes, bytes]:
    # AES-128 for data at rest in this synthetic sample.
    key = os.urandom(16)  # AES-128
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)
