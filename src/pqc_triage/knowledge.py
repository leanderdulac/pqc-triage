"""Public post-quantum migration facts used in prompts and reports.

Sources are public standards and guidance only:
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- NIST IR 8547 (transition to post-quantum cryptography standards)
- CISA / NSA CNSA 2.0 public guidance
"""

from __future__ import annotations

PROMPT_VERSION = "1"

PUBLIC_KNOWLEDGE = """
Public cryptographic facts for triage (do not invent standards):

Quantum impact:
- Shor's algorithm solves integer factorization and discrete logarithms.
  RSA, DSA, finite-field Diffie-Hellman, ECDH, ECDSA, EdDSA, X25519, X448,
  secp256k1, NIST P-256/P-384/P-521 and similar public-key schemes are
  quantum-vulnerable under Shor's algorithm.
- Grover's algorithm gives a quadratic speedup for unstructured search.
  Symmetric ciphers and hash functions are Grover-affected: AES-128 and
  SHA-256 lose effective security margin. AES-256 and SHA-384/SHA-512 are
  the usual replacements in public guidance such as CNSA 2.0.
- SHA-1 and MD5 are classically weak (collision attacks) in addition to
  any Grover consideration.

NIST post-quantum standards:
- FIPS 203: ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024) for key encapsulation.
- FIPS 204: ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87) for digital signatures.
- FIPS 205: SLH-DSA, a stateless hash-based signature scheme.

Migration direction (planning hints, not a certification):
- Key establishment / KEM / TLS key exchange: ML-KEM, often in a hybrid
  construction with a classical algorithm during transition.
- Signatures and certificates: ML-DSA, or SLH-DSA when a hash-based scheme
  is preferred.
- Symmetric encryption: prefer AES-256 over AES-128 when Grover margin matters.
- Hashing: prefer SHA-384 or SHA-512 over SHA-256 when a larger margin is required;
  replace SHA-1 and MD5 regardless of quantum considerations.
- NIST IR 8547 and CNSA 2.0 describe a transition away from quantum-vulnerable
  public-key algorithms. Hybrid deployments are a common interim step.

Classification rules:
- Real usage means the code, configuration, or protocol actually invokes,
  negotiates, stores, or depends on the primitive.
- Mentions include documentation, comments, tests, string literals that are
  not executed as crypto, and dead or unreachable code.
- If the snippet is insufficient, set usage_kind to uncertain and lower confidence.
- Results are advisory and require human review.
""".strip()


SHOR_PRIMITIVES = {
    "rsa",
    "dsa",
    "dh",
    "diffie-hellman",
    "diffiehellman",
    "ecdh",
    "ecdsa",
    "eddsa",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
    "secp256k1",
    "p-256",
    "p-384",
    "p-521",
    "secp256r1",
    "secp384r1",
    "prime256v1",
}

GROVER_PRIMITIVES = {
    "aes-128",
    "aes128",
    "aes-192",
    "sha-256",
    "sha256",
    "sha-3",
    "sha3",
}

WEAK_PRIMITIVES = {
    "sha-1",
    "sha1",
    "md5",
    "md4",
    "des",
    "3des",
    "rc4",
}
