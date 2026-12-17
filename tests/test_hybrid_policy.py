"""Tests T13 à T18 sur la politique de double signature hybride et le refus de rétrogradation."""

from pathlib import Path

import pytest

from secureboot_pq import bootloader, signer
from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.crypto.hybrid import verify_hybrid
from secureboot_pq.device_state import DeviceState, load
from secureboot_pq.errors import E_ALG, E_SIG
from secureboot_pq.image_format import (
    ED25519,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    MLDSA44,
    MLDSA65,
    pack_image,
    unpack_image,
)
from secureboot_pq.signer import sign_image


@pytest.fixture(scope="session")
def hybrid_keys() -> dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]]:
    """Génère les paires de clés hybrides Ed25519 + ML-DSA-44/65 une fois par session."""
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml44, sk_ml44 = SCHEME_MLDSA44.keygen()
    pk_ml65, sk_ml65 = SCHEME_MLDSA65.keygen()
    return {
        HYB_ED_MLDSA44: ((pk_ed, pk_ml44), (sk_ed, sk_ml44)),
        HYB_ED_MLDSA65: ((pk_ed, pk_ml65), (sk_ed, sk_ml65)),
    }


@pytest.mark.parametrize("alg", [HYB_ED_MLDSA44, HYB_ED_MLDSA65])
def test_t13_valid_hybrid_image_accepted(
    alg: int,
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T13 : image hybride valide acceptée par défaut (policy='hybrid')."""
    pk_hyb, sk_hyb = hybrid_keys[alg]
    state_path, slot_path = device_paths

    img = sign_image(sample_firmware, version=1, alg=alg, sk=sk_hyb)
    ok, code, msg = boot(img, pk_hyb, state_path, slot_path)

    assert ok is True
    assert code == ""
    assert msg == "v1"
    assert slot_path.read_bytes() == sample_firmware
    assert load(state_path).version == 1


def test_t14_missing_mldsa_signature_gives_e_sig(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T14 : retirer la signature ML-DSA d'une image hybride donne E_SIG."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths

    img = sign_image(sample_firmware, version=1, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    parsed = unpack_image(img)
    only_ed = pack_image(parsed["header"], parsed["payload"], [parsed["sigs"][0]])

    ok, code, _ = boot(only_ed, pk_hyb, state_path, slot_path)
    assert ok is False
    assert code == E_SIG
    assert not slot_path.exists()
    assert load(state_path).version == 0


def test_t15_missing_ed25519_signature_gives_e_sig(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T15 : retirer la signature Ed25519 d'une image hybride donne E_SIG."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths

    img = sign_image(sample_firmware, version=1, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    parsed = unpack_image(img)
    only_ml = pack_image(parsed["header"], parsed["payload"], [parsed["sigs"][1]])

    ok, code, _ = boot(only_ml, pk_hyb, state_path, slot_path)
    assert ok is False
    assert code == E_SIG
    assert not slot_path.exists()
    assert load(state_path).version == 0


def _install_initial_v1(
    pk_hyb: tuple[bytes, bytes],
    sk_hyb: tuple[bytes, bytes],
    state_path: Path,
    slot_path: Path,
) -> tuple[bytes, DeviceState]:
    """Installe une v1 hybride valide pour vérifier l'immuabilité du slot et de l'état."""
    img_v1 = sign_image(b"initial-hybrid-v1", version=1, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    ok, _, _ = boot(img_v1, pk_hyb, state_path, slot_path)
    assert ok is True
    return slot_path.read_bytes(), load(state_path)


def test_t16_tampered_or_swapped_hybrid_signatures_give_e_sig(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T16 : corrompre une seule signature ou échanger les deux donne E_SIG sans altérer slot/état."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths
    slot_before, state_before = _install_initial_v1(pk_hyb, sk_hyb, state_path, slot_path)

    img = sign_image(sample_firmware, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    parsed = unpack_image(img)
    sig_ed, sig_ml = parsed["sigs"]

    # Altération de la signature Ed25519 seule
    bad_ed = bytearray(sig_ed)
    bad_ed[0] ^= 0x01
    img_bad_ed = pack_image(parsed["header"], parsed["payload"], [bytes(bad_ed), sig_ml])
    ok1, code1, _ = boot(img_bad_ed, pk_hyb, state_path, slot_path)
    assert ok1 is False
    assert code1 == E_SIG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before

    # Altération de la signature ML-DSA seule
    bad_ml = bytearray(sig_ml)
    bad_ml[len(bad_ml) // 2] ^= 0x01
    img_bad_ml = pack_image(parsed["header"], parsed["payload"], [sig_ed, bytes(bad_ml)])
    ok2, code2, _ = boot(img_bad_ml, pk_hyb, state_path, slot_path)
    assert ok2 is False
    assert code2 == E_SIG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before

    # Signatures échangées de place
    img_swapped = pack_image(parsed["header"], parsed["payload"], [sig_ml, sig_ed])
    ok3, code3, _ = boot(img_swapped, pk_hyb, state_path, slot_path)
    assert ok3 is False
    assert code3 == E_SIG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before


def test_t17_ed25519_only_image_rejected_by_hybrid_policy(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T17 : image Ed25519 seule légitimement signée refusée (E_ALG) sans altérer slot/état."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    sk_ed, _ = sk_hyb
    state_path, slot_path = device_paths
    slot_before, state_before = _install_initial_v1(pk_hyb, sk_hyb, state_path, slot_path)

    img_ed = sign_image(sample_firmware, version=2, alg=ED25519, sk=sk_ed)
    ok, code, _ = boot(img_ed, pk_hyb, state_path, slot_path)

    assert ok is False
    assert code == E_ALG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before


@pytest.mark.parametrize("downgraded_alg", [ED25519, MLDSA44, MLDSA65])
def test_t18_downgraded_header_alg_gives_e_alg(
    downgraded_alg: int,
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T18 : remplacer le champ alg de l'en-tête par 1, 2 ou 3 donne E_ALG sans altérer slot/état."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths
    slot_before, state_before = _install_initial_v1(pk_hyb, sk_hyb, state_path, slot_path)

    img = bytearray(sign_image(sample_firmware, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb))
    img[5] = downgraded_alg

    ok, code, _ = boot(bytes(img), pk_hyb, state_path, slot_path)
    assert ok is False
    assert code == E_ALG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before


def test_hybrid_three_signatures_gives_e_sig(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """Une image HYB_ED_MLDSA44 portant trois signatures est refusée avec E_SIG."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths
    slot_before, state_before = _install_initial_v1(pk_hyb, sk_hyb, state_path, slot_path)

    img = sign_image(sample_firmware, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    parsed = unpack_image(img)
    sig_ed, sig_ml = parsed["sigs"]
    img_three_sigs = pack_image(
        parsed["header"], parsed["payload"], [sig_ed, sig_ml, sig_ed]
    )

    ok, code, _ = boot(img_three_sigs, pk_hyb, state_path, slot_path)
    assert ok is False
    assert code == E_SIG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before


def test_hybrid_alg4_changed_to_alg5_gives_e_sig(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """Une image HYB_ED_MLDSA44 dont le champ alg est remplacé par 5 est refusée avec E_SIG."""
    pk_hyb, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]
    state_path, slot_path = device_paths
    slot_before, state_before = _install_initial_v1(pk_hyb, sk_hyb, state_path, slot_path)

    img = bytearray(sign_image(sample_firmware, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb))
    img[5] = HYB_ED_MLDSA65

    ok, code, _ = boot(bytes(img), pk_hyb, state_path, slot_path)
    assert ok is False
    assert code == E_SIG
    assert slot_path.read_bytes() == slot_before
    assert load(state_path) == state_before


def test_verify_hybrid_has_no_short_circuit(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """Vérifie l'absence de court-circuit : ml_scheme.verify est appelé même si Ed25519 échoue."""
    (pk_ed, _), (sk_ed, _) = hybrid_keys[HYB_ED_MLDSA44]
    msg = b"header-46-bytes-test"
    valid_ed_sig = SCHEME_ED25519.sign(sk_ed, msg)
    bad_ed_sig = bytearray(valid_ed_sig)
    bad_ed_sig[0] ^= 0x01

    class CountingFakeMLScheme:
        name = "FAKE_ML"
        pk_size = 4
        sig_size = 4

        def __init__(self) -> None:
            self.verify_calls = 0

        def keygen(self) -> tuple[bytes, bytes]:
            return b"pk", b"sk"

        def sign(self, sk: bytes, message: bytes) -> bytes:
            return b"sig!"

        def verify(self, pk: bytes, message: bytes, sig: bytes) -> bool:
            self.verify_calls += 1
            return True

    fake_ml = CountingFakeMLScheme()
    result = verify_hybrid(
        pk_ed=pk_ed,
        pk_ml=b"1234",
        msg=msg,
        sigs=[bytes(bad_ed_sig), b"sig!"],
        ml_scheme=fake_ml,
    )

    assert result is False
    assert fake_ml.verify_calls == 1


def test_cli_hybrid_keygen_sign_and_bootloader(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Vérifie la CLI keygen/sign/bootloader en mode hybride (politique par défaut)."""
    secrets_dir = tmp_path / "secrets"
    fw_file = tmp_path / "fw.bin"
    fw_file.write_bytes(b"hybrid-cli-firmware")
    img_file = tmp_path / "fw_hyb.bin"
    published_json = tmp_path / "published.json"
    state_file = tmp_path / "device_state.json"
    slot_file = tmp_path / "slot.bin"

    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", published_json)

    assert signer.main(["keygen", "--alg", "HYB_ED_MLDSA44", "--out", str(secrets_dir)]) == 0
    key_dir = secrets_dir / "hyb_ed_mldsa44"
    for fname in ("ed.key", "ed.pub", "ml.key", "ml.pub"):
        assert (key_dir / fname).is_file()

    assert (
        signer.main(
            [
                "sign",
                "--firmware",
                str(fw_file),
                "--version",
                "1",
                "--alg",
                "HYB_ED_MLDSA44",
                "--key",
                str(key_dir),
                "--out",
                str(img_file),
            ]
        )
        == 0
    )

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
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "ACCEPTÉ v1" in out


def test_cli_policy_checked_before_loading_missing_hybrid_keys(
    tmp_path: Path,
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Vérifie que la CLI retourne E_ALG avant E_SIG si l'image est Ed25519 seule sans ed.pub/ml.pub."""
    _, (sk_ed, _) = hybrid_keys[HYB_ED_MLDSA44]
    _, sk_hyb = hybrid_keys[HYB_ED_MLDSA44]

    img_ed_path = tmp_path / "img_ed.bin"
    img_ed_path.write_bytes(sign_image(b"ed-only-fw", version=1, alg=ED25519, sk=sk_ed))

    img_hyb_path = tmp_path / "img_hyb.bin"
    img_hyb_path.write_bytes(
        sign_image(b"hyb-fw", version=1, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    )

    ed_only_key_dir = tmp_path / "ed25519_keys"
    ed_only_key_dir.mkdir()
    (ed_only_key_dir / "signing.pub").write_bytes(b"0" * 32)

    state_file = tmp_path / "device_state.json"
    slot_file = tmp_path / "slot.bin"

    capsys.readouterr()
    rc_ed = bootloader.main(
        [
            "--image",
            str(img_ed_path),
            "--pubkey",
            str(ed_only_key_dir),
            "--state",
            str(state_file),
            "--slot",
            str(slot_file),
        ]
    )
    out_ed = capsys.readouterr().out
    assert rc_ed == 1
    assert "REFUS E_ALG :" in out_ed

    rc_hyb = bootloader.main(
        [
            "--image",
            str(img_hyb_path),
            "--pubkey",
            str(ed_only_key_dir),
            "--state",
            str(state_file),
            "--slot",
            str(slot_file),
        ]
    )
    out_hyb = capsys.readouterr().out
    assert rc_hyb == 1
    assert "REFUS E_SIG :" in out_hyb


# --- Étape 8 (B6) : verify_hybrid appelé directement ---


@pytest.mark.parametrize("n_sigs", [0, 1, 3])
def test_verify_hybrid_direct_wrong_signature_count(
    n_sigs: int,
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """verify_hybrid appelé directement avec 0, 1 ou 3 signatures retourne False."""
    (pk_ed, pk_ml), (sk_ed, sk_ml) = hybrid_keys[HYB_ED_MLDSA44]
    msg = b"en-tete"
    sig_ed = SCHEME_ED25519.sign(sk_ed, msg)
    sig_ml = SCHEME_MLDSA44.sign(sk_ml, msg)
    sigs = [sig_ed, sig_ml, sig_ed][:n_sigs]
    assert verify_hybrid(pk_ed, pk_ml, msg, sigs, SCHEME_MLDSA44) is False


def test_verify_hybrid_direct_rejects_non_sequence_and_accepts_tuple(
    hybrid_keys: dict[int, tuple[tuple[bytes, bytes], tuple[bytes, bytes]]],
) -> None:
    """sigs qui n'est ni liste ni tuple : False ; tuple valide : True."""
    (pk_ed, pk_ml), (sk_ed, sk_ml) = hybrid_keys[HYB_ED_MLDSA44]
    msg = b"en-tete"
    sig_ed = SCHEME_ED25519.sign(sk_ed, msg)
    sig_ml = SCHEME_MLDSA44.sign(sk_ml, msg)
    assert verify_hybrid(pk_ed, pk_ml, msg, sig_ed + sig_ml, SCHEME_MLDSA44) is False  # type: ignore[arg-type]
    assert verify_hybrid(pk_ed, pk_ml, msg, (sig_ed, sig_ml), SCHEME_MLDSA44) is True
