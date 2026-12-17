"""Tests T19 et T20 : chaîne racine -> certificat -> image (fmt=2) et refus E_CERT."""

from pathlib import Path
import struct

import pytest

from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.device_state import DeviceState, load, save
from secureboot_pq.errors import E_ALG, E_CERT, E_SIG, RefusError
from secureboot_pq.image_format import (
    ED25519,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    pack_header,
    pack_image,
    unpack_image,
)
from secureboot_pq.keys.certificate import issue_certificate, verify_certificate
from secureboot_pq.keys.root import generate_root, sign_with_root
from secureboot_pq.signer import sign_image

KeyPair = tuple[tuple[bytes, bytes], tuple[bytes, bytes]]

BODY_LEN = 4 + 4 + 1 + 32 + 1312  # 1353
CERT_ZONES = {
    "key_id": 0,
    "epoch": 4,
    "alg": 8,
    "pk_ed": 9 + 10,
    "pk_ml": 41 + 500,
    "sig_ed_racine": BODY_LEN + 2 + 10,
    "sig_ml_racine": BODY_LEN + 2 + 64 + 2 + 1000,
}


@pytest.fixture(scope="session")
def root44():
    """Une racine hybride de niveau 44 pour la session."""
    return generate_root(44)


@pytest.fixture(scope="session")
def signing_key() -> KeyPair:
    """Une paire de clés de signature HYB_ED_MLDSA44 pour la session."""
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA44.keygen()
    return (pk_ed, pk_ml), (sk_ed, sk_ml)


@pytest.fixture(scope="session")
def cert_epoch1(root44, signing_key: KeyPair) -> bytes:
    """Certificat d'epoch 1 pour la clé de signature de la session."""
    _, root_keys = root44
    pk, _ = signing_key
    return issue_certificate(root_keys, 1, 1, HYB_ED_MLDSA44, pk[0], pk[1])


def _assert_untouched(state_path: Path, slot_path: Path) -> None:
    """Aucun refus ne crée le slot ni ne change la version."""
    assert not slot_path.exists()
    assert load(state_path).version == 0


def test_certificate_and_image_sizes(cert_epoch1: bytes, signing_key: KeyPair) -> None:
    """Certificat de 3841 octets, image fmt=2 de 6396 octets pour 19 octets de contenu."""
    _, sk = signing_key
    assert len(cert_epoch1) == 3841
    img = sign_image(b"firmware hybride v2", 2, HYB_ED_MLDSA44, sk, cert=cert_epoch1)
    assert len(img) == 6396
    assert unpack_image(img)["fmt"] == 2


def test_valid_certificate_and_fmt2_image_accepted(
    root44, signing_key: KeyPair, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """Certificat valide et image fmt=2 valide : ACCEPTÉ, contenu installé."""
    root_pk, _ = root44
    pk, sk = signing_key
    state_path, slot_path = device_paths
    info = verify_certificate(cert_epoch1, *root_pk)
    assert (info["key_id"], info["epoch"], info["alg"]) == (1, 1, HYB_ED_MLDSA44)
    assert (info["pk_ed"], info["pk_ml"]) == pk

    img = sign_image(b"fw-cert-v2", 2, HYB_ED_MLDSA44, sk, cert=cert_epoch1)
    ok, code, msg = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code, msg) == (True, "", "v2")
    assert slot_path.read_bytes() == b"fw-cert-v2"


def test_fmt1_image_refused_when_root_given(
    root44, signing_key: KeyPair, device_paths: tuple[Path, Path]
) -> None:
    """Avec une racine configurée, une image fmt=1 (sans certificat) est refusée : E_CERT."""
    root_pk, _ = root44
    pk, sk = signing_key
    state_path, slot_path = device_paths
    img = sign_image(b"fw-sans-cert", 2, HYB_ED_MLDSA44, sk)
    ok, code, _ = boot(img, pk, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_CERT)
    _assert_untouched(state_path, slot_path)


def test_certificate_epoch_equal_to_min_epoch_accepted(
    root44, signing_key: KeyPair, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """Un certificat d'epoch égal à min_epoch est accepté."""
    root_pk, _ = root44
    _, sk = signing_key
    state_path, slot_path = device_paths
    save(DeviceState(version=0, min_epoch=1), state_path)
    img = sign_image(b"fw-epoch-egal", 1, HYB_ED_MLDSA44, sk, cert=cert_epoch1)
    ok, _, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert ok is True
    assert load(state_path) == DeviceState(version=1, min_epoch=1)


def test_image_signatures_checked_with_certificate_keys(
    root44, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """Image signée par une clé non certifiée : E_SIG, même si pk fourni correspond à cette clé."""
    root_pk, _ = root44
    state_path, slot_path = device_paths
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA44.keygen()
    img = sign_image(b"fw-cle-pirate", 2, HYB_ED_MLDSA44, (sk_ed, sk_ml), cert=cert_epoch1)
    ok, code, _ = boot(img, (pk_ed, pk_ml), state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_SIG)
    _assert_untouched(state_path, slot_path)


def test_t19_certificate_signed_by_other_root(
    root44, signing_key: KeyPair, device_paths: tuple[Path, Path]
) -> None:
    """T19 : certificat signé par une autre racine : E_CERT."""
    root_pk, _ = root44
    pk, sk = signing_key
    state_path, slot_path = device_paths
    _, other_keys = generate_root(44)
    foreign_cert = issue_certificate(other_keys, 1, 1, HYB_ED_MLDSA44, pk[0], pk[1])

    with pytest.raises(RefusError) as exc_info:
        verify_certificate(foreign_cert, *root_pk)
    assert exc_info.value.code == E_CERT

    img = sign_image(b"fw-autre-racine", 2, HYB_ED_MLDSA44, sk, cert=foreign_cert)
    ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_CERT)
    _assert_untouched(state_path, slot_path)


@pytest.mark.parametrize("zone", list(CERT_ZONES))
def test_t20_modified_certificate_byte(
    zone: str,
    root44,
    signing_key: KeyPair,
    cert_epoch1: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T20 : un octet modifié dans chaque zone du certificat : E_CERT."""
    root_pk, _ = root44
    _, sk = signing_key
    state_path, slot_path = device_paths
    bad_cert = bytearray(cert_epoch1)
    bad_cert[CERT_ZONES[zone]] ^= 0x01

    with pytest.raises(RefusError) as exc_info:
        verify_certificate(bytes(bad_cert), *root_pk)
    assert exc_info.value.code == E_CERT

    img = sign_image(b"fw-cert-modifie", 2, HYB_ED_MLDSA44, sk, cert=bytes(bad_cert))
    ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_CERT)
    _assert_untouched(state_path, slot_path)


def test_t20_certificate_alg_differs_from_header_alg(
    root44, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """T20 : alg du certificat (4) différent de l'alg de l'en-tête (5) : E_CERT."""
    root_pk, _ = root44
    state_path, slot_path = device_paths
    payload = b"fw-alg-different"
    header = pack_header(HYB_ED_MLDSA65, 2, payload, fmt=2)
    img = pack_image(header, payload, [b"e" * 64, b"m" * 3309], cert=cert_epoch1)
    ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_CERT)
    _assert_untouched(state_path, slot_path)


def test_non_hybrid_certificate_refused(root44, signing_key: KeyPair) -> None:
    """Un certificat d'alg simple (1), même signé par la racine, est refusé : E_CERT."""
    root_pk, root_keys = root44
    pk, _ = signing_key
    with pytest.raises(ValueError):
        issue_certificate(root_keys, 1, 1, ED25519, pk[0], pk[1])

    body = struct.pack(">IIB", 1, 1, ED25519) + pk[0] + pk[1]
    forged = body + sign_with_root(root_keys, body)
    with pytest.raises(RefusError) as exc_info:
        verify_certificate(forged, *root_pk)
    assert exc_info.value.code == E_CERT


@pytest.fixture(scope="session")
def root65():
    """Une racine hybride de niveau 65 pour la session."""
    return generate_root(65)


@pytest.fixture(scope="session")
def signing_key65() -> KeyPair:
    """Une paire de clés de signature HYB_ED_MLDSA65 pour la session."""
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA65.keygen()
    return (pk_ed, pk_ml), (sk_ed, sk_ml)


def test_root65_certificate_mldsa65_issued_and_accepted(
    root65, signing_key65: KeyPair, device_paths: tuple[Path, Path]
) -> None:
    """Racine 65 + HYB_ED_MLDSA65 : certificat de 5370 octets, image de 8814 (8795 + 19), ACCEPTÉ."""
    root_pk, root_keys = root65
    pk, sk = signing_key65
    state_path, slot_path = device_paths
    cert = issue_certificate(root_keys, 7, 1, HYB_ED_MLDSA65, pk[0], pk[1])
    assert len(cert) == 4 + 4 + 1 + 32 + 1952 + 2 + 64 + 2 + 3309 == 5370
    info = verify_certificate(cert, *root_pk)
    assert (info["key_id"], info["alg"], info["pk_ml"]) == (7, HYB_ED_MLDSA65, pk[1])

    img = sign_image(b"firmware hybride v2", 2, HYB_ED_MLDSA65, sk, cert=cert)
    assert len(img) == 8814
    ok, code, msg = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code, msg) == (True, "", "v2")


def test_root_level_mismatch_refused(
    root44, root65, signing_key: KeyPair, signing_key65: KeyPair
) -> None:
    """Racine 65 avec alg 4, racine 44 avec alg 5 : ValueError à l'émission, E_CERT à la vérification."""
    pk44, _ = signing_key
    pk65, _ = signing_key65
    cases = [
        (root65, HYB_ED_MLDSA44, pk44),
        (root44, HYB_ED_MLDSA65, pk65),
    ]
    for (root_pk, root_keys), alg, pk in cases:
        with pytest.raises(ValueError):
            issue_certificate(root_keys, 1, 1, alg, pk[0], pk[1])
        body = struct.pack(">IIB", 1, 1, alg) + pk[0] + pk[1]
        forged = body + sign_with_root(root_keys, body)
        with pytest.raises(RefusError) as exc_info:
            verify_certificate(forged, *root_pk)
        assert exc_info.value.code == E_CERT


def test_ed25519_fmt2_image_in_root_mode_gives_e_alg(
    root44, signing_key: KeyPair, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """Image Ed25519 fmt=2 en mode racine (politique hybrid) : E_ALG avant E_CERT."""
    root_pk, _ = root44
    _, (sk_ed, _) = signing_key
    state_path, slot_path = device_paths
    img = sign_image(b"fw-ed-fmt2", 2, ED25519, sk_ed, cert=cert_epoch1)
    ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_ALG)
    _assert_untouched(state_path, slot_path)


@pytest.mark.parametrize(
    "key_id, epoch, pk_ed_len, pk_ml_len",
    [
        (-1, 1, 32, 1312),
        (2**32, 1, 32, 1312),
        (True, 1, 32, 1312),
        (1, -1, 32, 1312),
        (1, 2**32, 32, 1312),
        (1, 1, 31, 1312),
        (1, 1, 33, 1312),
        (1, 1, 32, 1311),
        (1, 1, 32, 1952),
    ],
)
def test_issue_certificate_rejects_bad_inputs(
    root44, key_id: int, epoch: int, pk_ed_len: int, pk_ml_len: int
) -> None:
    """issue_certificate : key_id ou epoch hors plage uint32, tailles de clé fausses : ValueError."""
    _, root_keys = root44
    with pytest.raises(ValueError):
        issue_certificate(
            root_keys, key_id, epoch, HYB_ED_MLDSA44, b"e" * pk_ed_len, b"m" * pk_ml_len
        )


def test_unreadable_state_in_root_mode_raises_value_error(
    root44, signing_key: KeyPair, cert_epoch1: bytes, device_paths: tuple[Path, Path]
) -> None:
    """boot() en mode racine avec un état illisible : ValueError, slot non créé."""
    root_pk, _ = root44
    _, sk = signing_key
    state_path, slot_path = device_paths
    state_path.write_text("{bad json", encoding="utf-8")
    img = sign_image(b"fw-etat-casse", 2, HYB_ED_MLDSA44, sk, cert=cert_epoch1)
    with pytest.raises(ValueError):
        boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert not slot_path.exists()
    assert state_path.read_text(encoding="utf-8") == "{bad json"


@pytest.mark.parametrize("cut", [0, 5, 1353, 3840])
def test_truncated_certificate_refused(root44, cert_epoch1: bytes, cut: int) -> None:
    """Un certificat tronqué ou suivi d'un octet en trop est refusé : E_CERT."""
    root_pk, _ = root44
    for blob in (cert_epoch1[:cut], cert_epoch1 + b"\x00"):
        with pytest.raises(RefusError) as exc_info:
            verify_certificate(blob, *root_pk)
        assert exc_info.value.code == E_CERT


# --- Étape 8 (B3) : verify_root_signed, generate_root et commande issue ---


def test_verify_root_signed_rejects_malformed_inputs(root44) -> None:
    """verify_root_signed retourne None pour un blob non bytes, une clé racine invalide ou une longueur annoncée fausse."""
    from secureboot_pq.keys.root import verify_root_signed

    root_pk, root_keys = root44
    body = b"corps-de-test"
    blob = body + sign_with_root(root_keys, body)
    assert verify_root_signed(blob, len(body), *root_pk) == body
    assert verify_root_signed("texte", len(body), *root_pk) is None  # type: ignore[arg-type]
    assert verify_root_signed(blob, len(body), root_pk[0][:31], root_pk[1]) is None
    assert verify_root_signed(blob, len(body), "ed", root_pk[1]) is None  # type: ignore[arg-type]
    assert verify_root_signed(blob, len(body), root_pk[0], "ml") is None  # type: ignore[arg-type]
    assert verify_root_signed(blob, len(body), root_pk[0], root_pk[1][:-1]) is None
    assert verify_root_signed(blob, -1, *root_pk) is None

    # Longueur de la signature Ed25519 annoncée à 63 au lieu de 64 (total inchangé).
    tampered = bytearray(blob)
    tampered[len(body) : len(body) + 2] = struct.pack(">H", 63)
    assert verify_root_signed(bytes(tampered), len(body), *root_pk) is None


def test_generate_root_rejects_unknown_level() -> None:
    """generate_root refuse un niveau autre que 44 ou 65."""
    with pytest.raises(ValueError):
        generate_root(87)


def test_cli_issue_error_paths(
    root44, signing_key: KeyPair, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Commande issue : racine absente, ml.pub de taille inattendue, epoch hors plage : code 1, aucun certificat."""
    from secureboot_pq.keys import certificate

    root_pk, root_keys = root44
    pk, _ = signing_key
    root_dir = tmp_path / "root44"
    root_dir.mkdir()
    for name, content in (("ed.key", root_keys.sk_ed), ("ed.pub", root_pk[0]),
                          ("ml.key", root_keys.sk_ml), ("ml.pub", root_pk[1])):
        (root_dir / name).write_bytes(content)
    key_dir = tmp_path / "signing"
    key_dir.mkdir()
    (key_dir / "ed.pub").write_bytes(pk[0])
    (key_dir / "ml.pub").write_bytes(pk[1])
    bad_root = tmp_path / "bad_root"
    bad_root.mkdir()
    (bad_root / "ml.pub").write_bytes(b"x" * 100)
    bad_key = tmp_path / "bad_key"
    bad_key.mkdir()
    (bad_key / "ed.pub").write_bytes(pk[0])
    (bad_key / "ml.pub").write_bytes(b"x" * 100)
    out = tmp_path / "cert.bin"

    def issue(root: Path, key: Path, epoch: str = "1") -> int:
        return certificate.main(["issue", "--root", str(root), "--signing-key", str(key),
                                 "--key-id", "1", "--epoch", epoch, "--out", str(out)])

    assert issue(tmp_path / "absente", key_dir) == 1
    assert issue(bad_root, key_dir) == 1
    assert issue(root_dir, bad_key) == 1
    assert issue(root_dir, key_dir, epoch=str(2**32)) == 1
    assert "Erreur" in capsys.readouterr().err
    assert not out.exists()
    assert issue(root_dir, key_dir) == 0
    assert len(out.read_bytes()) == 3841
