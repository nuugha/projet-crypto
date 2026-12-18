"""Sérialisation et analyse stricte du format d'image binaire SBPQ (pack_header, pack_image, unpack_image)."""

import hashlib
import struct
from typing import Any, Sequence

from secureboot_pq.errors import FormatError

MAGIC = b"SBPQ"

ED25519 = 1
MLDSA44 = 2
MLDSA65 = 3
HYB_ED_MLDSA44 = 4
HYB_ED_MLDSA65 = 5

FMT_NO_CERT = 1
FMT_WITH_CERT = 2

HEADER_SIZE = 46
MAX_PAYLOAD = 128 * 1024

VALID_FMTS: tuple[int, ...] = (FMT_NO_CERT, FMT_WITH_CERT)
VALID_ALGS: tuple[int, ...] = (
    ED25519,
    MLDSA44,
    MLDSA65,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
)

HEADER_STRUCT = struct.Struct(">4sBBII32s")
LEN_STRUCT = struct.Struct(">H")


def _validate_uint32(value: int, name: str) -> None:
    """Valide qu'une valeur est un entier non signé sur 32 bits."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} doit être un entier (reçu : {type(value).__name__}).")
    if value < 0 or value > 0xFFFFFFFF:
        raise ValueError(f"{name} hors plage uint32 (0..4294967295) : {value}.")


def pack_header(alg: int, version: int, payload: bytes, fmt: int = 1) -> bytes:
    """Construit l'en-tête binaire de 46 octets en big-endian avec SHA-256 du contenu."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload doit être de type bytes.")
    payload_bytes = bytes(payload)

    if fmt not in VALID_FMTS:
        raise ValueError(f"Format inconnu : {fmt} (attendu : 1 ou 2).")
    if alg not in VALID_ALGS:
        raise ValueError(f"Algorithme inconnu : {alg} (attendu : 1 à 5).")
    _validate_uint32(version, "version")

    size = len(payload_bytes)
    if size > MAX_PAYLOAD:
        raise ValueError(
            f"Taille du contenu ({size} octets) supérieure au maximum autorisé ({MAX_PAYLOAD} octets)."
        )

    sha256_digest = hashlib.sha256(payload_bytes).digest()
    return HEADER_STRUCT.pack(MAGIC, fmt, alg, version, size, sha256_digest)


def pack_image(
    header: bytes,
    payload: bytes,
    sigs: Sequence[bytes],
    cert: bytes | None = None,
) -> bytes:
    """Assemble l'en-tête, le contenu, le certificat éventuel (fmt=2) et les signatures."""
    if not isinstance(header, (bytes, bytearray)):
        raise TypeError("header doit être de type bytes.")
    header_bytes = bytes(header)
    if len(header_bytes) != HEADER_SIZE:
        raise ValueError(
            f"Taille d'en-tête invalide : {len(header_bytes)} octets (attendu : {HEADER_SIZE})."
        )

    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload doit être de type bytes.")
    payload_bytes = bytes(payload)

    _, fmt, _, _, size, _ = HEADER_STRUCT.unpack(header_bytes)
    if fmt not in VALID_FMTS:
        raise ValueError(f"Champ fmt invalide dans l'en-tête : {fmt} (attendu : 1 ou 2).")

    if cert is not None and fmt != FMT_WITH_CERT:
        raise ValueError(
            f"Incohérence : certificat fourni avec fmt={fmt} (attendu : fmt={FMT_WITH_CERT})."
        )
    if cert is None and fmt != FMT_NO_CERT:
        raise ValueError(
            f"Incohérence : certificat absent avec fmt={fmt} (attendu : fmt={FMT_NO_CERT})."
        )

    if len(payload_bytes) != size:
        raise ValueError(
            f"Taille de payload ({len(payload_bytes)}) incohérente avec l'en-tête ({size})."
        )

    parts: list[bytes] = [header_bytes, payload_bytes]

    if cert is not None:
        if not isinstance(cert, (bytes, bytearray)):
            raise TypeError("cert doit être de type bytes.")
        cert_bytes = bytes(cert)
        if len(cert_bytes) == 0 or len(cert_bytes) > 0xFFFF:
            raise ValueError(
                f"Taille de certificat invalide : {len(cert_bytes)} octets (1..65535 attendu)."
            )
        parts.append(LEN_STRUCT.pack(len(cert_bytes)))
        parts.append(cert_bytes)

    for idx, sig in enumerate(sigs):
        if not isinstance(sig, (bytes, bytearray)):
            raise TypeError(f"Signature #{idx} doit être de type bytes.")
        sig_bytes = bytes(sig)
        if len(sig_bytes) == 0 or len(sig_bytes) > 0xFFFF:
            raise ValueError(
                f"Taille de signature #{idx} invalide : {len(sig_bytes)} octets (1..65535 attendu)."
            )
        parts.append(LEN_STRUCT.pack(len(sig_bytes)))
        parts.append(sig_bytes)

    return b"".join(parts)


def unpack_image(blob: bytes) -> dict[str, Any]:
    """Analyse strictement une image binaire et retourne ses champs sans vérification crypto.

    La clé "layout" liste (nom du bloc, position, longueur) dans l'ordre du découpage.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise FormatError(
            f"Image invalide : type bytes attendu (reçu : {type(blob).__name__})."
        )
    data = bytes(blob)

    if len(data) < HEADER_SIZE:
        raise FormatError(
            f"Image tronquée : {len(data)} octets reçus (minimum {HEADER_SIZE} octets pour l'en-tête)."
        )

    header = data[:HEADER_SIZE]
    layout: list[tuple[str, int, int]] = [("en-tête", 0, HEADER_SIZE)]
    magic, fmt, alg, version, size, sha256_digest = HEADER_STRUCT.unpack(header)

    if magic != MAGIC:
        raise FormatError(f"Magic invalide : {magic!r} (attendu : {MAGIC!r}).")
    if fmt not in VALID_FMTS:
        raise FormatError(f"Version de format fmt inconnue : {fmt} (attendu : 1 ou 2).")
    if alg not in VALID_ALGS:
        raise FormatError(f"Identifiant d'algorithme alg inconnu : {alg} (attendu : 1 à 5).")
    if size > MAX_PAYLOAD:
        raise FormatError(
            f"Champ size trop grand : {size} octets (maximum autorisé : {MAX_PAYLOAD})."
        )

    offset = HEADER_SIZE
    if offset + size > len(data):
        raise FormatError(
            f"Contenu tronqué : {len(data) - offset} octets disponibles pour {size} annoncés."
        )
    payload = data[offset : offset + size]
    layout.append(("contenu", offset, size))
    offset += size

    cert: bytes | None = None
    if fmt == FMT_WITH_CERT:
        if offset + LEN_STRUCT.size > len(data):
            raise FormatError("Certificat absent ou longueur de certificat tronquée avec fmt=2.")
        (cert_len,) = LEN_STRUCT.unpack_from(data, offset)
        layout.append(("longueur du certificat", offset, LEN_STRUCT.size))
        offset += LEN_STRUCT.size
        if cert_len == 0:
            raise FormatError("Certificat vide (longueur 0) avec fmt=2.")
        if offset + cert_len > len(data):
            raise FormatError(
                f"Certificat tronqué : longueur {cert_len} dépasse la fin de l'image."
            )
        cert = data[offset : offset + cert_len]
        layout.append(("certificat", offset, cert_len))
        offset += cert_len

    sigs: list[bytes] = []
    while offset < len(data):
        if offset + LEN_STRUCT.size > len(data):
            raise FormatError(
                "Octet en trop ou longueur de signature tronquée après la dernière signature."
            )
        (sig_len,) = LEN_STRUCT.unpack_from(data, offset)
        layout.append((f"longueur de la signature {len(sigs) + 1}", offset, LEN_STRUCT.size))
        offset += LEN_STRUCT.size
        if sig_len == 0:
            raise FormatError("Signature de longueur nulle invalide.")
        if offset + sig_len > len(data):
            raise FormatError(
                f"Signature tronquée : longueur {sig_len} dépasse la fin de l'image."
            )
        sigs.append(data[offset : offset + sig_len])
        layout.append((f"signature {len(sigs)}", offset, sig_len))
        offset += sig_len

    return {
        "header": header,
        "fmt": fmt,
        "alg": alg,
        "version": version,
        "size": size,
        "sha256": sha256_digest,
        "payload": payload,
        "cert": cert,
        "sigs": sigs,
        "layout": layout,
    }
