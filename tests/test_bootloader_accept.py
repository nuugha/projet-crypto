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
    unpack_image,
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


# --- Étape 8 (B1) : refus de sécurité du bootloader non encore couverts ---


def _refused(img: bytes, pk: object, state_path: Path, slot_path: Path, **kw: object) -> str:
    """Présente img, vérifie le refus sans installation et retourne le code."""
    ok, code, _ = boot(img, pk, state_path, slot_path, **kw)  # type: ignore[arg-type]
    assert ok is False
    assert not slot_path.exists()
    assert load(state_path).version == 0
    return code


def test_single_signature_refusals(
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """Mode simple : 0 ou 2 signatures, clé absente, signature de mauvaise taille : E_SIG."""
    pk, sk = single_alg_keys[ED25519]
    state_path, slot_path = device_paths
    header = pack_header(ED25519, 1, sample_firmware)
    good_sig = signer.ALG_ID_TO_SCHEME[ED25519].sign(sk, header)
    images = [
        pack_image(header, sample_firmware, []),
        pack_image(header, sample_firmware, [good_sig, good_sig]),
        pack_image(header, sample_firmware, [good_sig[:63]]),
        pack_image(header, sample_firmware, [good_sig + b"\x00"]),
    ]
    for img in images:
        assert _refused(img, pk, state_path, slot_path, policy="any") == E_SIG
    valid = pack_image(header, sample_firmware, [good_sig])
    assert _refused(valid, None, state_path, slot_path, policy="any") == E_SIG
    assert _refused(valid, (pk, pk), state_path, slot_path, policy="any") == E_SIG


def test_hybrid_key_and_size_refusals(
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    device_paths: tuple[Path, Path],
) -> None:
    """Mode hybride : clé non couple, clé Ed25519 ou ML-DSA de mauvaise taille, 2e signature de mauvaise taille : E_SIG."""
    pk_ed, sk_ed = single_alg_keys[ED25519]
    pk_ml, sk_ml = single_alg_keys[MLDSA44]
    state_path, slot_path = device_paths
    img = sign_image(b"fw-hybride", 1, HYB_ED_MLDSA44, (sk_ed, sk_ml))
    for bad_pk in (pk_ed + pk_ml, (pk_ed,), (pk_ed[:31], pk_ml), (pk_ed, pk_ml[:-1]), ("ed", pk_ml)):
        assert _refused(img, bad_pk, state_path, slot_path) == E_SIG

    parsed = unpack_image(img)
    sig_ed, sig_ml = parsed["sigs"]
    short_ml = pack_image(parsed["header"], parsed["payload"], [sig_ed, sig_ml[:-1]])
    assert _refused(short_ml, (pk_ed, pk_ml), state_path, slot_path) == E_SIG
    ok, _, _ = boot(img, (pk_ed, pk_ml), state_path, slot_path)
    assert ok is True


@pytest.mark.parametrize("policy", ["", "HYBRID", "none", "all"])
def test_unknown_policy_gives_e_alg(
    policy: str,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """Politique inconnue : refus par défaut avec E_ALG."""
    pk, sk = single_alg_keys[ED25519]
    state_path, slot_path = device_paths
    img = sign_image(sample_firmware, 1, ED25519, sk)
    assert _refused(img, pk, state_path, slot_path, policy=policy) == E_ALG


@pytest.mark.parametrize("bad_root", [b"x" * 32, (b"x" * 32,), [b"a", b"b", b"c"]])
def test_malformed_root_pk_gives_e_cert(
    bad_root: object,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    device_paths: tuple[Path, Path],
) -> None:
    """root_pk qui n'est pas un couple (pk_ed, pk_ml) : E_CERT."""
    _, sk_ed = single_alg_keys[ED25519]
    _, sk_ml = single_alg_keys[MLDSA44]
    state_path, slot_path = device_paths
    payload = b"fw-racine-malformee"
    header = pack_header(HYB_ED_MLDSA44, 1, payload, fmt=2)
    img = pack_image(header, payload, [b"e" * 64, b"m" * 2420], cert=b"c" * 100)
    assert _refused(img, None, state_path, slot_path, root_pk=bad_root) == E_CERT


def test_slot_write_failure_leaves_no_temp_file_and_state_unchanged(
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Échec de os.replace pendant l'écriture du slot : exception, aucun fichier temporaire, état inchangé."""
    pk, sk = single_alg_keys[ED25519]
    state_path, slot_path = device_paths
    img = sign_image(sample_firmware, 1, ED25519, sk)

    def failing_replace(*args: object) -> None:
        raise OSError("panne simulée")

    monkeypatch.setattr(bootloader.os, "replace", failing_replace)
    with pytest.raises(OSError):
        boot(img, pk, state_path, slot_path, policy="any")
    assert not slot_path.exists()
    assert list(slot_path.parent.glob("*.tmp")) == []
    assert not state_path.exists()


def test_cli_image_not_found_gives_e_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI : fichier image introuvable : REFUS E_FORMAT, code 1."""
    capsys.readouterr()
    rc = bootloader.main(
        ["--image", str(tmp_path / "absent.bin"), "--pubkey", str(tmp_path), "--policy", "any",
         "--state", str(tmp_path / "s.json"), "--slot", str(tmp_path / "slot.bin")]
    )
    assert rc == 1
    assert "REFUS E_FORMAT :" in capsys.readouterr().out
    assert not (tmp_path / "slot.bin").exists()


# --- Étape 8 (B8) : chemins d'erreur du signataire ---


def test_sign_image_rejects_wrong_key_types(
    single_alg_keys: dict[int, tuple[bytes, bytes]],
) -> None:
    """sign_image : clé simple non bytes, clé hybride non couple ou de types invalides : TypeError."""
    _, sk_ed = single_alg_keys[ED25519]
    _, sk_ml = single_alg_keys[MLDSA44]
    with pytest.raises(TypeError):
        sign_image(b"fw", 1, ED25519, (sk_ed, sk_ml))
    with pytest.raises(TypeError):
        sign_image(b"fw", 1, HYB_ED_MLDSA44, sk_ed)
    with pytest.raises(TypeError):
        sign_image(b"fw", 1, HYB_ED_MLDSA44, (sk_ed, sk_ml, sk_ed))
    with pytest.raises(TypeError):
        sign_image(b"fw", 1, HYB_ED_MLDSA44, ("ed", sk_ml))


def _sign_cli(fw: Path, version: str, alg: str, key: Path, out: Path, *extra: str) -> int:
    """Lance signer.main sign avec les arguments donnés."""
    return signer.main(
        ["sign", "--firmware", str(fw), "--version", version, "--alg", alg,
         "--key", str(key), "--out", str(out), *extra]
    )


@pytest.mark.parametrize(
    "published_content",
    ["{pas du json", "[1, 2]", '{"autre": 1}', '{"last_version": -1}', '{"last_version": true}', '{"last_version": "3"}'],
)
def test_cli_sign_refuses_invalid_published_file(
    published_content: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """published.json illisible ou incohérent : refus de signer (code 1), aucune image écrite."""
    published = tmp_path / "published.json"
    published.write_text(published_content, encoding="utf-8")
    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", published)
    assert signer.main(["keygen", "--alg", "ED25519", "--out", str(tmp_path)]) == 0
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"fw")
    out = tmp_path / "img.bin"
    assert _sign_cli(fw, "1", "ED25519", tmp_path / "ed25519", out) == 1
    assert not out.exists()
    assert published.read_text(encoding="utf-8") == published_content


def test_cli_sign_error_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Version hors uint32, firmware absent, clés absentes, certificat absent, clé corrompue : code 1, rien d'écrit."""
    published = tmp_path / "published.json"
    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", published)
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"fw")
    out = tmp_path / "img.bin"
    empty = tmp_path / "vide"
    empty.mkdir()
    assert signer.main(["keygen", "--alg", "ED25519", "--out", str(tmp_path)]) == 0
    key = tmp_path / "ed25519"

    assert _sign_cli(fw, "-1", "ED25519", key, out) == 1
    assert _sign_cli(fw, str(2**32), "ED25519", key, out) == 1
    assert _sign_cli(tmp_path / "absent.bin", "1", "ED25519", key, out) == 1
    assert _sign_cli(fw, "1", "ED25519", empty, out) == 1
    assert _sign_cli(fw, "1", "HYB_ED_MLDSA44", empty, out) == 1
    assert _sign_cli(fw, "1", "ED25519", key, out, "--cert", str(tmp_path / "absent.cert")) == 1

    corrupted = tmp_path / "corrompue"
    corrupted.mkdir()
    (corrupted / "signing.key").write_bytes(b"trop court")
    assert _sign_cli(fw, "1", "ED25519", corrupted, out) == 1
    err = capsys.readouterr().err
    assert "Erreur" in err
    assert not out.exists()
    assert not published.exists()


def test_published_version_save_failure_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Échec de os.replace en enregistrant published.json : exception, aucun fichier temporaire."""
    published = tmp_path / "published.json"

    def failing_replace(*args: object) -> None:
        raise OSError("panne simulée")

    monkeypatch.setattr(signer.os, "replace", failing_replace)
    with pytest.raises(OSError):
        signer._save_last_published_version(published, 3)
    assert not published.exists()
    assert list(tmp_path.glob("*.tmp")) == []
