"""Synthetic tests. Mentions RSA without being production usage."""

def test_rsa_label():
    assert "RSA" in "RSA-2048 session key"
