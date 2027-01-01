"""Mentions that a scanner may over-report as cryptographic usage."""

# Historical note: this module used to wrap RSA, but the call was removed.

HELP = "Do not paste RSA private keys into tickets."


def unused_example():
    if False:
        algorithm = "ECDSA with secp256k1"
        return algorithm
    return None
