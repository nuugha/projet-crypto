"""Codes de refus (E_FORMAT, E_ALG, E_CERT, E_REVOKED, E_SIG, E_HASH, E_VERSION) et exceptions du bootloader."""

E_FORMAT = "E_FORMAT"
E_ALG = "E_ALG"
E_CERT = "E_CERT"
E_REVOKED = "E_REVOKED"
E_SIG = "E_SIG"
E_HASH = "E_HASH"
E_VERSION = "E_VERSION"

REFUSAL_CODES: tuple[str, ...] = (
    E_FORMAT,
    E_ALG,
    E_CERT,
    E_REVOKED,
    E_SIG,
    E_HASH,
    E_VERSION,
)


class RefusError(Exception):
    """Exception de base levée lors d'un refus du bootloader."""

    def __init__(self, code: str, message: str) -> None:
        """Initialise l'exception avec un code de motif et un message explicite."""
        self.code = code
        self.message = message
        super().__init__(f"{code} : {message}")


class FormatError(RefusError):
    """Exception levée lorsqu'une image binaire est mal formée ou tronquée."""

    def __init__(self, message: str) -> None:
        """Initialise une erreur de format avec le code E_FORMAT."""
        super().__init__(E_FORMAT, message)
