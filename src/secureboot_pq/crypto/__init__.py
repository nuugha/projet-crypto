"""Registre des algorithmes de signature supportés par SecureBoot-PQ."""

from secureboot_pq.crypto.ed25519_impl import ED25519
from secureboot_pq.crypto.interface import SignatureScheme
from secureboot_pq.crypto.mldsa_impl import MLDSA44, MLDSA65

SCHEMES: dict[str, SignatureScheme] = {
    "ED25519": ED25519,
    "MLDSA44": MLDSA44,
    "MLDSA65": MLDSA65,
}

__all__ = ["SignatureScheme", "ED25519", "MLDSA44", "MLDSA65", "SCHEMES"]
