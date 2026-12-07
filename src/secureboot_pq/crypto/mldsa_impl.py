"""Implémentation ML-DSA-44 et ML-DSA-65 via dilithium-py."""

from typing import Any

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65


class _MLDSAScheme:
    """Adaptateur générique ML-DSA conforme au protocole SignatureScheme."""

    def __init__(self, name: str, impl: Any, pk_size: int, sig_size: int) -> None:
        """Initialise l'adaptateur pour un niveau de sécurité ML-DSA donné."""
        self.name = name
        self._impl = impl
        self.pk_size = pk_size
        self.sig_size = sig_size

    def keygen(self) -> tuple[bytes, bytes]:
        """Génère une paire de clés (pk, sk) en octets."""
        pk, sk = self._impl.keygen()
        return bytes(pk), bytes(sk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Signe msg avec la clé privée sk."""
        if not isinstance(sk, (bytes, bytearray)):
            raise TypeError("sk doit être de type bytes.")
        if not isinstance(msg, (bytes, bytearray)):
            raise TypeError("msg doit être de type bytes.")
        return bytes(self._impl.sign(bytes(sk), bytes(msg)))

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        """Vérifie une signature ML-DSA ; retourne False sans lever d'exception si invalide."""
        if (
            not isinstance(pk, (bytes, bytearray))
            or not isinstance(msg, (bytes, bytearray))
            or not isinstance(sig, (bytes, bytearray))
        ):
            return False
        if len(pk) != self.pk_size or len(sig) != self.sig_size:
            return False
        try:
            return bool(self._impl.verify(bytes(pk), bytes(msg), bytes(sig)))
        except Exception:
            return False


MLDSA44 = _MLDSAScheme("MLDSA44", ML_DSA_44, pk_size=1312, sig_size=2420)
MLDSA65 = _MLDSAScheme("MLDSA65", ML_DSA_65, pk_size=1952, sig_size=3309)
