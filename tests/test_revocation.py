"""Tests T21 à T24 : révocation par min_epoch et scénario complet de fuite de clé."""

from pathlib import Path
import struct

import pytest

from attacks import key_leak
from secureboot_pq import bootloader, signer
from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.device_state import DeviceState, load, save
from secureboot_pq.errors import E_CERT, E_REVOKED, RefusError
from secureboot_pq.image_format import HYB_ED_MLDSA44
from secureboot_pq.keys import certificate, revocation, root
from secureboot_pq.keys.certificate import issue_certificate
from secureboot_pq.keys.revocation import apply_revocation, make_revocation
from secureboot_pq.keys.root import RootKeys, generate_root
from secureboot_pq.signer import sign_image

KeyPair = tuple[tuple[bytes, bytes], tuple[bytes, bytes]]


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


def test_t21_revocation_then_lower_epoch_certificate_refused(
    root44, signing_key: KeyPair, device_paths: tuple[Path, Path]
) -> None:
    """T21 : révocation valide (min_epoch 2), puis image d'un certificat d'epoch 1 : E_REVOKED."""
    root_pk, root_keys = root44
    pk, sk = signing_key
    state_path, slot_path = device_paths
    cert = issue_certificate(root_keys, 1, 1, HYB_ED_MLDSA44, pk[0], pk[1])

    assert apply_revocation(make_revocation(root_keys, 2), *root_pk, state_path) == 2
    assert load(state_path) == DeviceState(version=0, min_epoch=2)

    img = sign_image(b"fw-epoch-1", 3, HYB_ED_MLDSA44, sk, cert=cert)
    ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
    assert (ok, code) == (False, E_REVOKED)
    assert not slot_path.exists()
    assert load(state_path) == DeviceState(version=0, min_epoch=2)


@pytest.mark.parametrize("new_min_epoch", [3, 2])
def test_t22_revocation_not_greater_than_current_refused(
    root44, tmp_path: Path, new_min_epoch: int
) -> None:
    """T22 : new_min_epoch inférieur ou égal à l'actuel (3) : E_CERT, min_epoch inchangé."""
    root_pk, root_keys = root44
    state_path = tmp_path / "state.json"
    save(DeviceState(version=7, min_epoch=3), state_path)

    with pytest.raises(RefusError) as exc_info:
        apply_revocation(make_revocation(root_keys, new_min_epoch), *root_pk, state_path)
    assert exc_info.value.code == E_CERT
    assert load(state_path) == DeviceState(version=7, min_epoch=3)


def test_t23_revocation_signed_by_signing_key_refused(
    root44, signing_key: KeyPair, tmp_path: Path
) -> None:
    """T23 : révocation signée par la clé de signature au lieu de la racine : E_CERT."""
    root_pk, _ = root44
    _, sk = signing_key
    state_path = tmp_path / "state.json"
    save(DeviceState(version=1, min_epoch=1), state_path)
    fake_root = RootKeys(sk[0], sk[1], SCHEME_MLDSA44)

    with pytest.raises(RefusError) as exc_info:
        apply_revocation(make_revocation(fake_root, 5), *root_pk, state_path)
    assert exc_info.value.code == E_CERT
    assert load(state_path) == DeviceState(version=1, min_epoch=1)


@pytest.mark.parametrize("position", [0, 7, 10 + 2 + 5, 10 + 2 + 64 + 2 + 100])
def test_tampered_or_malformed_revocation_refused(
    root44, tmp_path: Path, position: int
) -> None:
    """Révocation dont un octet est modifié, tronquée ou allongée : E_CERT, état intact."""
    root_pk, root_keys = root44
    state_path = tmp_path / "state.json"
    blob = make_revocation(root_keys, 4)
    tampered = bytearray(blob)
    tampered[position] ^= 0x01
    for bad in (bytes(tampered), blob[:-1], blob + b"\x00"):
        with pytest.raises(RefusError) as exc_info:
            apply_revocation(bad, *root_pk, state_path)
        assert exc_info.value.code == E_CERT
    assert load(state_path) == DeviceState()


def test_revocation_with_wrong_tag_refused(root44, tmp_path: Path) -> None:
    """Un message signé par la racine mais sans l'étiquette REVOKE est refusé : E_CERT."""
    root_pk, root_keys = root44
    body = b"REVOKX" + struct.pack(">I", 9)
    blob = body + root.sign_with_root(root_keys, body)
    with pytest.raises(RefusError) as exc_info:
        apply_revocation(blob, *root_pk, tmp_path / "state.json")
    assert exc_info.value.code == E_CERT


def test_t24_key_leak_scenario() -> None:
    """T24 : run() de key_leak.py retourne les huit résultats attendus."""
    lines = key_leak.run()
    assert len(lines) == 8
    assert lines == key_leak.EXPECTED
    assert "REFUS E_REVOKED" in lines[5]


def test_cli_root_certificate_sign_boot_and_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI : racine, certificat, image fmt=2 acceptée, révocation appliquée puis E_REVOKED."""
    secrets_dir = tmp_path / "secrets"
    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", tmp_path / "published.json")
    state, slot = tmp_path / "state.json", tmp_path / "slot.bin"
    fw = tmp_path / "fw.txt"
    fw.write_bytes(b"firmware hybride v2")

    assert root.main(["keygen", "--level", "44", "--out", str(secrets_dir)]) == 0
    assert signer.main(["keygen", "--alg", "HYB_ED_MLDSA44", "--out", str(secrets_dir)]) == 0
    root_dir, key_dir = secrets_dir / "root44", secrets_dir / "hyb_ed_mldsa44"
    cert_file = tmp_path / "cert_A.bin"
    assert certificate.main(
        ["issue", "--root", str(root_dir), "--signing-key", str(key_dir),
         "--key-id", "1", "--epoch", "1", "--out", str(cert_file)]
    ) == 0
    assert cert_file.stat().st_size == 3841

    img = tmp_path / "img_c2.bin"
    assert signer.main(
        ["sign", "--firmware", str(fw), "--version", "2", "--alg", "HYB_ED_MLDSA44",
         "--key", str(key_dir), "--cert", str(cert_file), "--out", str(img)]
    ) == 0
    assert img.stat().st_size == 6396

    boot_args = ["--image", str(img), "--root-pub", str(root_dir),
                 "--state", str(state), "--slot", str(slot)]
    capsys.readouterr()
    assert bootloader.main(boot_args) == 0
    assert "ACCEPTÉ v2" in capsys.readouterr().out

    rev = tmp_path / "rev.bin"
    assert revocation.main(
        ["make", "--root", str(root_dir), "--new-min-epoch", "2", "--out", str(rev)]
    ) == 0
    rev_args = ["--apply-revocation", str(rev), "--root-pub", str(root_dir), "--state", str(state)]
    capsys.readouterr()
    assert bootloader.main(rev_args) == 0
    assert "RÉVOCATION APPLIQUÉE min_epoch=2" in capsys.readouterr().out
    assert bootloader.main(rev_args) == 1
    assert "REFUS E_CERT :" in capsys.readouterr().out

    img3 = tmp_path / "img_c3.bin"
    assert signer.main(
        ["sign", "--firmware", str(fw), "--version", "3", "--alg", "HYB_ED_MLDSA44",
         "--key", str(key_dir), "--cert", str(cert_file), "--out", str(img3)]
    ) == 0
    boot_args[1] = str(img3)
    assert bootloader.main(boot_args) == 1
    assert "REFUS E_REVOKED :" in capsys.readouterr().out
    assert load(state) == DeviceState(version=2, min_epoch=2)


def _write_root_dir(root_dir: Path, root_pk: tuple[bytes, bytes], files: tuple[str, ...]) -> None:
    """Écrit dans root_dir les fichiers publics de la racine demandés (ed.pub, ml.pub)."""
    root_dir.mkdir(parents=True, exist_ok=True)
    content = {"ed.pub": root_pk[0], "ml.pub": root_pk[1]}
    for name in files:
        (root_dir / name).write_bytes(content[name])


@pytest.mark.parametrize(
    "argv",
    [
        ["--apply-revocation", "rev.bin", "--state", "state.json"],
        ["--apply-revocation", "rev.bin", "--root-pub", "root", "--image", "img.bin"],
        ["--pubkey", "keys"],
        ["--image", "img.bin"],
    ],
    ids=[
        "revocation_sans_root_pub",
        "revocation_avec_image",
        "image_absente",
        "pubkey_absente_sans_root_pub",
    ],
)
def test_cli_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """Combinaisons d'options interdites : erreur d'usage argparse (code 2), aucune action."""
    with pytest.raises(SystemExit) as exc_info:
        bootloader.main(argv)
    assert exc_info.value.code == 2
    assert "error" in capsys.readouterr().err


@pytest.mark.parametrize("present", [("ed.pub",), ("ml.pub",), ()])
def test_cli_root_pub_file_missing_gives_e_cert(
    present: tuple[str, ...],
    root44,
    signing_key: KeyPair,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """ed.pub ou ml.pub absent du dossier racine : REFUS E_CERT, code 1, slot non créé."""
    root_pk, root_keys = root44
    pk, sk = signing_key
    cert = issue_certificate(root_keys, 1, 1, HYB_ED_MLDSA44, pk[0], pk[1])
    img = tmp_path / "img.bin"
    img.write_bytes(sign_image(b"fw-racine-incomplete", 2, HYB_ED_MLDSA44, sk, cert=cert))
    root_dir = tmp_path / "root44"
    _write_root_dir(root_dir, root_pk, present)
    slot = tmp_path / "slot.bin"

    capsys.readouterr()
    rc = bootloader.main(
        ["--image", str(img), "--root-pub", str(root_dir),
         "--state", str(tmp_path / "state.json"), "--slot", str(slot)]
    )
    assert rc == 1
    assert "REFUS E_CERT :" in capsys.readouterr().out
    assert not slot.exists()


def test_cli_revocation_file_missing_gives_e_cert(
    root44, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fichier de révocation introuvable : REFUS E_CERT, code 1, état non créé."""
    root_pk, _ = root44
    root_dir = tmp_path / "root44"
    _write_root_dir(root_dir, root_pk, ("ed.pub", "ml.pub"))
    state = tmp_path / "state.json"

    capsys.readouterr()
    rc = bootloader.main(
        ["--apply-revocation", str(tmp_path / "absent.bin"),
         "--root-pub", str(root_dir), "--state", str(state)]
    )
    assert rc == 1
    assert "REFUS E_CERT :" in capsys.readouterr().out
    assert not state.exists()


# --- Étape 8 (B4) : make_revocation et commandes make / --apply-revocation ---


@pytest.mark.parametrize("bad_epoch", [-1, 2**32, True, "2", 2.0])
def test_make_revocation_rejects_bad_epoch(root44, bad_epoch: object) -> None:
    """make_revocation refuse un new_min_epoch non entier ou hors plage uint32."""
    _, root_keys = root44
    with pytest.raises(ValueError):
        make_revocation(root_keys, bad_epoch)  # type: ignore[arg-type]


def test_cli_make_with_missing_root_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Commande make avec un dossier racine absent : code 1, aucun fichier écrit."""
    out = tmp_path / "rev.bin"
    rc = revocation.main(["make", "--root", str(tmp_path / "absente"), "--new-min-epoch", "2", "--out", str(out)])
    assert rc == 1
    assert "Erreur" in capsys.readouterr().err
    assert not out.exists()


def test_cli_apply_revocation_with_unreadable_state(
    root44, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--apply-revocation sur un état illisible : REFUS sans code E_*, code 1, état inchangé."""
    root_pk, root_keys = root44
    root_dir = tmp_path / "root44"
    _write_root_dir(root_dir, root_pk, ("ed.pub", "ml.pub"))
    rev = tmp_path / "rev.bin"
    rev.write_bytes(make_revocation(root_keys, 2))
    state = tmp_path / "state.json"
    state.write_text("{pas du json", encoding="utf-8")

    capsys.readouterr()
    rc = bootloader.main(["--apply-revocation", str(rev), "--root-pub", str(root_dir), "--state", str(state)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "REFUS : état de l'objet illisible" in out
    assert "E_" not in out
    assert state.read_text(encoding="utf-8") == "{pas du json"
