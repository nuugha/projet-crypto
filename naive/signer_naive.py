# ATTENTION : CODE VOLONTAIREMENT VULNÉRABLE (ne signe que le contenu, pas l'en-tête).
"""Outil de signature naïf volontairement vulnérable : signe uniquement le contenu avec Ed25519."""

from secureboot_pq.crypto import ED25519
from secureboot_pq.image_format import ED25519 as ALG_ED25519
from secureboot_pq.image_format import pack_header, pack_image


def sign_naive(firmware: bytes, version: int, sk: bytes) -> bytes:
    """Construit une image Ed25519 en ne signant que le contenu (vulnérable à M2)."""
    header = pack_header(alg=ALG_ED25519, version=version, payload=firmware, fmt=1)
    signature = ED25519.sign(sk, firmware)
    return pack_image(header, firmware, [signature])
