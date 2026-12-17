"""Test T05 sur l'acceptation d'une image valide et la mise à jour du compteur de version."""

from pathlib import Path

import pytest

from secureboot_pq import bootloader, signer
from secureboot_pq.bootloader import boot
from secureboot_pq.device_state import load
from secureboot_pq.errors import E_ALG, E_CERT, E_FORMAT, E_SIG
from secureboot_pq.image_format import (
    ED25519,
    HYB_ED_MLDSA44,
    MLDSA44,
    MLDSA65,
    pack_header,
    pack_image,
)
from secureboot_pq.signer import sign_image


@pytest.mark.parametrize("alg", [ED25519, MLDSA44, MLDSA65])
def test_t05_bootloader_accepts_valid_image_and_updates_state(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T05 : image valide acceptée, firmware installé dans le slot et compteur mis à jour."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths

    img_v1 = sign_image(sample_firmware, version=1, alg=alg, sk=sk)
    ok, code, msg = boot(img_v1, pk, state_path, slot_path, policy="any")

    assert ok is True
    assert code == ""
    assert msg == "v1"
    assert slot_path.read_bytes() == sample_firmware
    assert load(state_path).version == 1

    firmware_v2 = sample_firmware + b"-v2"
    img_v2 = sign_image(firmware_v2, version=2, alg=alg, sk=sk)
    ok2, code2, msg2 = boot(img_v2, pk, state_path, slot_path, policy="any")

    assert ok2 is True
    assert code2 == ""
    assert msg2 == "v2"
    assert slot_path.read_bytes() == firmware_v2
    assert load(state_path).version == 2


def test_bootloader_policy_hybrid_and_cert_refused_in_step4(
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """Vérifie que policy='hybrid' retourne E_ALG et fmt=2 retourne E_CERT à l'étape 4."""
    pk, sk = single_alg_keys[ED25519]
    state_path, slot_path = device_paths

    img = sign_image(sample_firmware, version=1, alg=ED25519, sk=sk)
    ok_hyb, code_hyb, _ = boot(img, pk, state_path, slot_path, policy="hybrid")
    assert ok_hyb is False
    assert code_hyb == E_ALG

    hdr_hyb = pack_header(HYB_ED_MLDSA44, 1, sample_firmware, fmt=1)
    img_hyb_alg = pack_image(hdr_hyb, sample_firmware, [b"x" * 64])
    ok_alg, code_alg, _ = boot(img_hyb_alg, pk, state_path, slot_path, policy="any")
    assert ok_alg is False
    assert code_alg == E_ALG

    hdr_cert = pack_header(ED25519, 1, sample_firmware, fmt=2)
    img_cert = pack_image(hdr_cert, sample_firmware, [b"x" * 64], cert=b"fake-cert")
    ok_cert, code_cert, _ = boot(img_cert, pk, state_path, slot_path, policy="any")
    assert ok_cert is False
    assert code_cert == E_CERT

    ok_fmt, code_fmt, _ = boot(b"BAD", pk, state_path, slot_path, policy="any")
    assert ok_fmt is False
    assert code_fmt == E_FORMAT


def test_cli_signer_and_bootloader_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Vérifie la CLI de signer (keygen, sign, anti-retour publié) et de bootloader."""
    secrets_dir = tmp_path / "secrets"
    fw_file = tmp_path / "fw.bin"
    fw_file.write_bytes(b"firmware-cli-payload")
    img_v3 = tmp_path / "fw_v3.bin"
    img_v2 = tmp_path / "fw_v2.bin"
    published_json = tmp_path / "published.json"
    state_file = tmp_path / "device_state.json"
    slot_file = tmp_path / "slot.bin"

    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", published_json)

    assert signer.main(["keygen", "--alg", "ED25519", "--out", str(secrets_dir)]) == 0
    key_dir = secrets_dir / "ed25519"
    assert (key_dir / "signing.key").is_file()
    assert (key_dir / "signing.pub").is_file()

    assert (
        signer.main(
            [
                "sign",
                "--firmware",
                str(fw_file),
                "--version",
                "3",
                "--alg",
                "ED25519",
                "--key",
                str(key_dir),
                "--out",
                str(img_v3),
            ]
        )
        == 0
    )

    assert (
        signer.main(
            [
                "sign",
                "--firmware",
                str(fw_file),
                "--version",
                "2",
                "--alg",
                "ED25519",
                "--key",
                str(key_dir),
                "--out",
                str(img_v2),
            ]
        )
        == 1
    )
    assert not img_v2.exists()

    capsys.readouterr()
    rc_ok = bootloader.main(
        [
            "--image",
            str(img_v3),
            "--pubkey",
            str(key_dir),
            "--state",
            str(state_file),
            "--slot",
            str(slot_file),
            "--policy",
            "any",
        ]
    )
    out_ok = capsys.readouterr().out
    assert rc_ok == 0
    assert "ACCEPTÉ v3" in out_ok

    rc_refus = bootloader.main(
        [
            "--image",
            str(img_v3),
            "--pubkey",
            str(key_dir),
            "--state",
            str(state_file),
            "--slot",
            str(slot_file),
            "--policy",
            "any",
        ]
    )
    out_refus = capsys.readouterr().out
    assert rc_refus == 1
    assert "REFUS E_VERSION :" in out_refus

    wrong_pk_dir = tmp_path / "wrong_pk"
    wrong_pk_dir.mkdir()
    (wrong_pk_dir / "signing.pub").write_bytes(b"short-key")
    ok_sig, code_sig, _ = boot(
        img_v3.read_bytes(), b"short-key", state_file, slot_file, policy="any"
    )
    assert ok_sig is False
    assert code_sig == E_SIG


def test_cli_unreadable_state_refused_without_e_format(
    tmp_path: Path,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Un état JSON illisible donne un refus (code 1) sans code E_* et sans installation."""
    pk, sk = single_alg_keys[ED25519]
    key_dir = tmp_path / "ed25519"
    key_dir.mkdir()
    (key_dir / "signing.pub").write_bytes(pk)
    img_file = tmp_path / "img.bin"
    img_file.write_bytes(sign_image(b"fw-etat-illisible", version=1, alg=ED25519, sk=sk))
    state_file = tmp_path / "device_state.json"
    state_file.write_text("{bad json", encoding="utf-8")
    slot_file = tmp_path / "slot.bin"

    capsys.readouterr()
    rc = bootloader.main(
        [
            "--image",
            str(img_file),
            "--pubkey",
            str(key_dir),
            "--state",
            str(state_file),
            "--slot",
            str(slot_file),
            "--policy",
            "any",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    assert "REFUS :" in out
    assert "E_FORMAT" not in out
    assert not slot_file.exists()
    assert state_file.read_text(encoding="utf-8") == "{bad json"
