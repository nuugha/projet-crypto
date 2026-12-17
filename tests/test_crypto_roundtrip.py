"""Tests T03 et T04 sur les opérations keygen, sign, verify et les tailles attendues."""

import pytest

from secureboot_pq.crypto import SCHEMES, SignatureScheme

EXPECTED_SIZES: dict[str, tuple[int, int]] = {
    "ED25519": (32, 64),
    "MLDSA44": (1312, 2420),
    "MLDSA65": (1952, 3309),
}


@pytest.fixture(scope="session")
def session_keypairs() -> dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]]:
    """Génère deux paires de clés par algorithme une seule fois par session de test."""
    return {
        name: (scheme.keygen(), scheme.keygen())
        for name, scheme in SCHEMES.items()
    }


def test_schemes_order_and_protocol() -> None:
    """Vérifie l'ordre de SCHEMES et la conformité au protocole SignatureScheme."""
    assert list(SCHEMES.keys()) == ["ED25519", "MLDSA44", "MLDSA65"]
    for scheme in SCHEMES.values():
        assert isinstance(scheme, SignatureScheme)


@pytest.mark.parametrize("scheme_name", list(SCHEMES.keys()))
def test_t03_keygen_sign_verify_and_sizes(
    scheme_name: str,
    session_keypairs: dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """T03 : keygen, sign et verify réussissent ; tailles pk et sig conformes à la section 8."""
    scheme = SCHEMES[scheme_name]
    (pk, sk), _ = session_keypairs[scheme_name]
    message = b"SBPQ-header-46-bytes-test-message"

    expected_pk_size, expected_sig_size = EXPECTED_SIZES[scheme_name]
    assert scheme.pk_size == expected_pk_size
    assert scheme.sig_size == expected_sig_size
    assert isinstance(pk, bytes)
    assert isinstance(sk, bytes)
    assert len(pk) == scheme.pk_size

    sig = scheme.sign(sk, message)
    assert isinstance(sig, bytes)
    assert len(sig) == scheme.sig_size
    assert scheme.verify(pk, message, sig) is True


@pytest.mark.parametrize("scheme_name", list(SCHEMES.keys()))
def test_t04_verify_rejects_invalid_inputs_without_exception(
    scheme_name: str,
    session_keypairs: dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """T04 : verify retourne False sans exception pour message/clé/signature invalides."""
    scheme = SCHEMES[scheme_name]
    (pk, sk), (other_pk, _) = session_keypairs[scheme_name]
    message = b"firmware-header-payload"
    sig = scheme.sign(sk, message)

    # Autre message
    assert scheme.verify(pk, b"autre-message", sig) is False

    # Autre clé publique
    assert scheme.verify(other_pk, message, sig) is False

    # Signature avec un octet modifié
    tampered_sig = bytearray(sig)
    tampered_sig[len(tampered_sig) // 2] ^= 0x01
    assert scheme.verify(pk, message, bytes(tampered_sig)) is False

    # Signature tronquée
    assert scheme.verify(pk, message, sig[:-1]) is False
    assert scheme.verify(pk, message, sig[:10]) is False

    # Signature vide
    assert scheme.verify(pk, message, b"") is False

    # Signature trop longue
    assert scheme.verify(pk, message, sig + b"\x00") is False


# --- Étape 8 (B5) : verify ne lève jamais, sign refuse les entrées invalides ---


@pytest.mark.parametrize("name", list(SCHEMES))
@pytest.mark.parametrize(
    "pk_ok, msg, sig_ok",
    [(False, b"m", True), (True, "m", True), (True, b"m", False)],
    ids=["pk_non_bytes", "msg_non_bytes", "sig_non_bytes"],
)
def test_verify_returns_false_on_non_bytes_inputs(
    name: str,
    pk_ok: bool,
    msg: object,
    sig_ok: bool,
    session_keypairs: dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """verify retourne False, sans exception, si une entrée n'est pas en octets."""
    scheme = SCHEMES[name]
    (pk, sk), _ = session_keypairs[name]
    sig = scheme.sign(sk, b"m")
    result = scheme.verify(pk if pk_ok else "pk", msg, sig if sig_ok else "sig")  # type: ignore[arg-type]
    assert result is False


@pytest.mark.parametrize("name", list(SCHEMES))
def test_sign_rejects_non_bytes_inputs(
    name: str,
    session_keypairs: dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """sign lève une exception explicite si la clé ou le message n'est pas en octets."""
    scheme = SCHEMES[name]
    (_, sk), _ = session_keypairs[name]
    with pytest.raises((TypeError, ValueError)):
        scheme.sign("cle", b"m")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scheme.sign(sk, "message")  # type: ignore[arg-type]


def test_ed25519_sign_rejects_wrong_key_length() -> None:
    """Ed25519.sign refuse une clé privée qui ne fait pas 32 octets."""
    with pytest.raises(ValueError):
        SCHEMES["ED25519"].sign(b"k" * 31, b"m")


@pytest.mark.parametrize("name", ["MLDSA44", "MLDSA65"])
def test_mldsa_verify_returns_false_when_library_raises(
    name: str,
    session_keypairs: dict[str, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Si dilithium-py lève pendant verify, l'adaptateur retourne False sans propager."""
    scheme = SCHEMES[name]
    (pk, sk), _ = session_keypairs[name]
    sig = scheme.sign(sk, b"m")

    class RaisingImpl:
        def verify(self, *args: object) -> bool:
            raise RuntimeError("erreur interne simulée")

    monkeypatch.setattr(scheme, "_impl", RaisingImpl())
    assert scheme.verify(pk, b"m", sig) is False


def test_ed25519_verify_returns_false_on_invalid_public_key_point() -> None:
    """Ed25519.verify retourne False pour une clé publique de 32 octets qui n'est pas un point valide."""
    scheme = SCHEMES["ED25519"]
    _, sk = scheme.keygen()
    sig = scheme.sign(sk, b"m")
    assert scheme.verify(b"\xff" * 32, b"m", sig) is False
