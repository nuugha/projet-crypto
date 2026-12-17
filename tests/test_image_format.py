"""Tests T01 et T02 sur la sérialisation déterministe et le refus des formats mal formés."""

import hashlib
import struct

import pytest

from secureboot_pq.errors import E_FORMAT, FormatError, RefusError
from secureboot_pq.image_format import (
    ED25519,
    HEADER_SIZE,
    HEADER_STRUCT,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    LEN_STRUCT,
    MAGIC,
    MAX_PAYLOAD,
    MLDSA44,
    MLDSA65,
    pack_header,
    pack_image,
    unpack_image,
)


def test_pack_header_size_and_magic() -> None:
    """Vérifie que l'en-tête fait exactement 46 octets et commence par b'SBPQ'."""
    payload = b"firmware-demo-v1"
    header = pack_header(alg=ED25519, version=1, payload=payload)
    assert len(header) == 46
    assert header.startswith(b"SBPQ")


@pytest.mark.parametrize("fmt,cert", [(1, None), (2, b"fake-cert-bytes")])
@pytest.mark.parametrize("sigs", [[], [b"sig-1"], [b"sig-1", b"sig-2"]])
def test_t01_pack_unpack_roundtrip(
    fmt: int, cert: bytes | None, sigs: list[bytes]
) -> None:
    """T01 : pack puis unpack redonne les mêmes champs pour fmt 1 et 2, avec 0, 1 ou 2 signatures."""
    payload = b"\x01\x02\x03firmware-payload"
    alg = HYB_ED_MLDSA44 if fmt == 2 else ED25519
    version = 42

    header = pack_header(alg=alg, version=version, payload=payload, fmt=fmt)
    blob = pack_image(header, payload, sigs, cert=cert)
    parsed = unpack_image(blob)

    assert parsed["header"] == header
    assert parsed["fmt"] == fmt
    assert parsed["alg"] == alg
    assert parsed["version"] == version
    assert parsed["size"] == len(payload)
    assert parsed["sha256"] == hashlib.sha256(payload).digest()
    assert parsed["payload"] == payload
    assert parsed["cert"] == cert
    assert parsed["sigs"] == sigs


def test_t02_image_shorter_than_header() -> None:
    """T02 : refuse une image plus courte que 46 octets."""
    with pytest.raises(FormatError) as exc_info:
        unpack_image(b"SBPQ" + b"\x00" * 10)
    assert isinstance(exc_info.value, RefusError)
    assert exc_info.value.code == E_FORMAT


def test_t02_empty_image() -> None:
    """T02 : refuse une image vide."""
    with pytest.raises(FormatError) as exc_info:
        unpack_image(b"")
    assert exc_info.value.code == E_FORMAT


def test_t02_wrong_magic() -> None:
    """T02 : refuse un magic différent de SBPQ."""
    payload = b"abc"
    header = bytearray(pack_header(ED25519, 1, payload))
    header[0:4] = b"NOPE"
    blob = bytes(header) + payload
    with pytest.raises(FormatError):
        unpack_image(blob)


@pytest.mark.parametrize("bad_fmt", [0, 3, 255])
def test_t02_unknown_fmt(bad_fmt: int) -> None:
    """T02 : refuse un champ fmt inconnu."""
    payload = b"abc"
    header = HEADER_STRUCT.pack(
        MAGIC, bad_fmt, ED25519, 1, len(payload), hashlib.sha256(payload).digest()
    )
    with pytest.raises(FormatError):
        unpack_image(header + payload)


@pytest.mark.parametrize("bad_alg", [0, 6, 99])
def test_t02_unknown_alg(bad_alg: int) -> None:
    """T02 : refuse un identifiant d'algorithme inconnu."""
    payload = b"abc"
    header = HEADER_STRUCT.pack(
        MAGIC, 1, bad_alg, 1, len(payload), hashlib.sha256(payload).digest()
    )
    with pytest.raises(FormatError):
        unpack_image(header + payload)


def test_t02_size_exceeds_max_payload() -> None:
    """T02 : refuse une image annonçant size > MAX_PAYLOAD."""
    oversized = MAX_PAYLOAD + 1
    header = HEADER_STRUCT.pack(
        MAGIC, 1, MLDSA44, 1, oversized, hashlib.sha256(b"").digest()
    )
    with pytest.raises(FormatError):
        unpack_image(header)


def test_t02_truncated_payload() -> None:
    """T02 : refuse une image plus courte que le contenu annoncé par size."""
    payload = b"0123456789"
    header = pack_header(MLDSA65, 1, payload)
    blob = header + payload[:-1]
    with pytest.raises(FormatError):
        unpack_image(blob)


def test_t02_signature_length_exceeds_eof() -> None:
    """T02 : refuse une longueur de signature qui dépasse la fin de l'image."""
    payload = b"data"
    header = pack_header(ED25519, 1, payload)
    blob = header + payload + LEN_STRUCT.pack(10) + b"short"
    with pytest.raises(FormatError):
        unpack_image(blob)


def test_t02_cert_length_exceeds_eof() -> None:
    """T02 : refuse une longueur de certificat qui dépasse la fin de l'image."""
    payload = b"data"
    header = pack_header(HYB_ED_MLDSA65, 1, payload, fmt=2)
    blob = header + payload + LEN_STRUCT.pack(20) + b"tiny-cert"
    with pytest.raises(FormatError):
        unpack_image(blob)


@pytest.mark.parametrize("trailing", [b"\x01", b"\x00\x00", b"\xff\xff\x00"])
def test_t02_trailing_bytes_after_last_signature(trailing: bytes) -> None:
    """T02 : refuse tout octet en trop après la dernière signature."""
    payload = b"data"
    header = pack_header(ED25519, 1, payload)
    blob = pack_image(header, payload, [b"sig-ok"]) + trailing
    with pytest.raises(FormatError):
        unpack_image(blob)


def test_t02_missing_cert_when_fmt_2() -> None:
    """T02 : refuse une image fmt=2 sans certificat."""
    payload = b"data"
    header = pack_header(HYB_ED_MLDSA44, 1, payload, fmt=2)
    with pytest.raises(FormatError):
        unpack_image(header + payload)


def test_t02_empty_cert_when_fmt_2() -> None:
    """T02 : refuse une image fmt=2 avec un certificat de longueur nulle."""
    payload = b"data"
    header = pack_header(HYB_ED_MLDSA44, 1, payload, fmt=2)
    with pytest.raises(FormatError):
        unpack_image(header + payload + struct.pack(">H", 0))


def test_pack_image_rejects_cert_fmt_mismatch() -> None:
    """Vérifie que pack_image lève ValueError si cert est incohérent avec fmt."""
    payload = b"data"
    header_fmt1 = pack_header(ED25519, 1, payload, fmt=1)
    header_fmt2 = pack_header(HYB_ED_MLDSA44, 1, payload, fmt=2)

    with pytest.raises(ValueError):
        pack_image(header_fmt1, payload, [b"sig"], cert=b"unexpected-cert")

    with pytest.raises(ValueError):
        pack_image(header_fmt2, payload, [b"sig"], cert=None)


# --- Étape 8 (B7) : validations d'entrée de pack_header, pack_image et unpack_image ---


@pytest.mark.parametrize(
    "kwargs, exc",
    [
        ({"alg": ED25519, "version": "5", "payload": b"x"}, ValueError),
        ({"alg": ED25519, "version": True, "payload": b"x"}, ValueError),
        ({"alg": ED25519, "version": -1, "payload": b"x"}, ValueError),
        ({"alg": ED25519, "version": 2**32, "payload": b"x"}, ValueError),
        ({"alg": ED25519, "version": 1, "payload": "texte"}, TypeError),
        ({"alg": ED25519, "version": 1, "payload": b"x", "fmt": 3}, ValueError),
        ({"alg": 9, "version": 1, "payload": b"x"}, ValueError),
        ({"alg": ED25519, "version": 1, "payload": b"x" * (MAX_PAYLOAD + 1)}, ValueError),
    ],
)
def test_pack_header_rejects_bad_inputs(kwargs: dict, exc: type) -> None:
    """pack_header refuse version hors uint32, contenu non bytes, fmt/alg inconnus, contenu trop gros."""
    with pytest.raises(exc):
        pack_header(**kwargs)


def test_pack_image_rejects_bad_inputs() -> None:
    """pack_image refuse en-tête/contenu/certificat/signatures de type ou de taille invalides."""
    payload = b"abc"
    header = pack_header(ED25519, 1, payload)
    header_fmt2 = pack_header(ED25519, 1, payload, fmt=2)
    bad_fmt_header = header[:4] + bytes([7]) + header[5:]
    cases = [
        (lambda: pack_image("x" * 46, payload, []), TypeError),
        (lambda: pack_image(header[:45], payload, []), ValueError),
        (lambda: pack_image(header, "abc", []), TypeError),
        (lambda: pack_image(bad_fmt_header, payload, []), ValueError),
        (lambda: pack_image(header, payload + b"d", []), ValueError),
        (lambda: pack_image(header_fmt2, payload, [], cert="cert"), TypeError),
        (lambda: pack_image(header_fmt2, payload, [], cert=b""), ValueError),
        (lambda: pack_image(header, payload, ["sig"]), TypeError),
        (lambda: pack_image(header, payload, [b""]), ValueError),
        (lambda: pack_image(header, payload, [b"s" * 0x10000]), ValueError),
    ]
    for call, exc in cases:
        with pytest.raises(exc):
            call()


@pytest.mark.parametrize("blob", ["SBPQ" * 20, None, 1234, [1, 2, 3]])
def test_unpack_image_rejects_non_bytes(blob: object) -> None:
    """unpack_image refuse toute entrée qui n'est pas en octets : FormatError (E_FORMAT)."""
    with pytest.raises(FormatError) as exc_info:
        unpack_image(blob)  # type: ignore[arg-type]
    assert exc_info.value.code == E_FORMAT
