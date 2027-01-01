"""Synthetic key-exchange helper for the pqc-triage sample app."""

from cryptography.hazmat.primitives.asymmetric import ec


def make_ecdh_key():
    # Real ECDH usage on NIST P-256.
    return ec.generate_private_key(ec.SECP256R1())
