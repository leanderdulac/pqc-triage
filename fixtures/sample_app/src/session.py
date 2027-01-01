"""Synthetic session helper for the pqc-triage sample app."""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


def issue_session_key():
    # Real RSA usage: generate a signing key for session tokens.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key


def sign_session(private_key, payload: bytes) -> bytes:
    return private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
