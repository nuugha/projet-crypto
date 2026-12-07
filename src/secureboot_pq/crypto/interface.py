"""Contrat commun keygen, sign et verify pour les algorithmes de signature."""

from typing import Protocol, runtime_checkable


@runtime_checkable
class SignatureScheme(Protocol):
    """Interface commune à tous les algorithmes de signature de SecureBoot-PQ."""

    name: str
    pk_size: int
    sig_size: int

    def keygen(self) -> tuple[bytes, bytes]:
        """Génère une paire de clés (clé_publique, clé_privée) en octets."""
        ...

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Signe le message msg avec la clé privée sk et retourne la signature."""
        ...

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        """Vérifie la signature sig sur msg avec pk ; retourne False sans exception si invalide."""
        ...
