"""Implémentation Ed25519 via cryptography avec clés publiques et privées en octets bruts."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class _Ed25519Scheme:
    """Schéma de signature Ed25519 conforme au protocole SignatureScheme."""

    name: str = "ED25519"
    pk_size: int = 32
    sig_size: int = 64
    _sk_size: int = 32

    def keygen(self) -> tuple[bytes, bytes]:
        """Génère une paire de clés Ed25519 (pk, sk) de 32 octets chacune."""
        private_key = Ed25519PrivateKey.generate()
        pk = private_key.public_key().public_bytes_raw()
        sk = private_key.private_bytes_raw()
        return pk, sk

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Signe msg avec la clé privée brute sk (32 octets)."""
        if not isinstance(sk, (bytes, bytearray)) or len(sk) != self._sk_size:
            raise ValueError(
                f"Clé privée Ed25519 invalide : {len(sk) if isinstance(sk, (bytes, bytearray)) else type(sk).__name__} (32 octets attendus)."
            )
        if not isinstance(msg, (bytes, bytearray)):
            raise TypeError("msg doit être de type bytes.")
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(sk))
        return private_key.sign(bytes(msg))

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        """Vérifie une signature Ed25519 ; retourne False sans lever d'exception si invalide."""
        if (
            not isinstance(pk, (bytes, bytearray))
            or not isinstance(msg, (bytes, bytearray))
            or not isinstance(sig, (bytes, bytearray))
        ):
            return False
        if len(pk) != self.pk_size or len(sig) != self.sig_size:
            return False
        try:
            public_key = Ed25519PublicKey.from_public_bytes(bytes(pk))
            public_key.verify(bytes(sig), bytes(msg))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


ED25519 = _Ed25519Scheme()
