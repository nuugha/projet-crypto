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
