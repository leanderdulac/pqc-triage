"""Synthetic legacy hashing helper for the pqc-triage sample app."""

import hashlib


def fingerprint(data: bytes) -> str:
    # SHA-1 is classically weak and should be replaced.
    return hashlib.sha1(data).hexdigest()
