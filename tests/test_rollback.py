"""Tests T09 à T12 sur la protection anti-rollback et la comparaison avec la version naïve."""

from pathlib import Path
import struct

import pytest

from naive.bootloader_naive import boot_naive
from naive.signer_naive import sign_naive
from secureboot_pq.bootloader import boot
from secureboot_pq.device_state import load
from secureboot_pq.errors import E_SIG, E_VERSION
from secureboot_pq.image_format import ED25519, MLDSA44
from secureboot_pq.signer import sign_image


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t09_t11_replay_older_version_gives_e_version_and_no_change(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    device_paths: tuple[Path, Path],
) -> None:
    """T09 & T11 : rejouer v1 après v5 donne E_VERSION sans modifier slot ni état."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths

    fw_v1 = b"firmware-v1"
    fw_v5 = b"firmware-v5"
    img_v1 = sign_image(fw_v1, version=1, alg=alg, sk=sk)
    img_v5 = sign_image(fw_v5, version=5, alg=alg, sk=sk)

    ok5, _, _ = boot(img_v5, pk, state_path, slot_path, policy="any")
    assert ok5 is True
    state_before = load(state_path)
    slot_before = slot_path.read_bytes()

    ok1, code1, _ = boot(img_v1, pk, state_path, slot_path, policy="any")
    assert ok1 is False
    assert code1 == E_VERSION
    assert load(state_path) == state_before
    assert slot_path.read_bytes() == slot_before


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t10_t11_replay_same_version_gives_e_version_and_no_change(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    device_paths: tuple[Path, Path],
) -> None:
    """T10 & T11 : présenter une image de même version que l'état donne E_VERSION."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths

    fw_v5 = b"firmware-v5"
    fw_v5_alt = b"firmware-v5-autre"
    img_v5 = sign_image(fw_v5, version=5, alg=alg, sk=sk)
    img_v5_alt = sign_image(fw_v5_alt, version=5, alg=alg, sk=sk)

    ok5, _, _ = boot(img_v5, pk, state_path, slot_path, policy="any")
    assert ok5 is True
    state_before = load(state_path)
    slot_before = slot_path.read_bytes()

    ok_same, code_same, _ = boot(img_v5_alt, pk, state_path, slot_path, policy="any")
    assert ok_same is False
    assert code_same == E_VERSION
    assert load(state_path) == state_before
    assert slot_path.read_bytes() == slot_before


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t12_forged_version_accepted_on_naive_refused_on_fixed_with_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    tmp_path: Path,
) -> None:
    """T12 : v1 avec champ version modifié en 6 est acceptée par boot_naive et refusée (E_SIG) par boot."""
    pk_ed, sk_ed = single_alg_keys[ED25519]
    pk_alg, sk_alg = single_alg_keys[alg]

    fw_v1 = b"FIRMWARE v1 : contient une faille"
    fw_v5 = b"FIRMWARE v5 : faille corrigee"

    # Côté naïf (Ed25519 uniquement)
    naive_state = tmp_path / "naive_state.json"
    naive_slot = tmp_path / "naive_slot.bin"
    naive_v5 = sign_naive(fw_v5, version=5, sk=sk_ed)
    naive_v1 = sign_naive(fw_v1, version=1, sk=sk_ed)

    ok_nv5, _ = boot_naive(naive_v5, pk_ed, naive_state, naive_slot)
    assert ok_nv5 is True

    forged_naive_v1 = bytearray(naive_v1)
    forged_naive_v1[6:10] = struct.pack(">I", 6)
    ok_n_attack, _ = boot_naive(bytes(forged_naive_v1), pk_ed, naive_state, naive_slot)
    assert ok_n_attack is True
    assert naive_slot.read_bytes() == fw_v1

    # Côté corrigé (Ed25519 et ML-DSA-44)
    fixed_state = tmp_path / f"fixed_state_{alg}.json"
    fixed_slot = tmp_path / f"fixed_slot_{alg}.bin"
    fixed_v5 = sign_image(fw_v5, version=5, alg=alg, sk=sk_alg)
    fixed_v1 = sign_image(fw_v1, version=1, alg=alg, sk=sk_alg)

    ok_fv5, _, _ = boot(fixed_v5, pk_alg, fixed_state, fixed_slot, policy="any")
    assert ok_fv5 is True

    forged_fixed_v1 = bytearray(fixed_v1)
    forged_fixed_v1[6:10] = struct.pack(">I", 6)
    ok_f_attack, code_f_attack, _ = boot(
        bytes(forged_fixed_v1), pk_alg, fixed_state, fixed_slot, policy="any"
    )
    assert ok_f_attack is False
    assert code_f_attack == E_SIG
    assert load(fixed_state).version == 5
    assert fixed_slot.read_bytes() == fw_v5


# --- Étape 8 (B2) : état de l'objet illisible ou invalide ---


@pytest.mark.parametrize(
    "content",
    [
        "{pas du json",
        "[1, 2]",
        '{"version": 3}',
        '{"min_epoch": 0}',
        '{"version": -1, "min_epoch": 0}',
        '{"version": true, "min_epoch": 0}',
        '{"version": 1, "min_epoch": "0"}',
    ],
)
def test_invalid_state_file_raises_value_error(content: str, tmp_path: Path) -> None:
    """load refuse un état JSON invalide, non objet, incomplet ou mal typé : ValueError (pas de remise à zéro)."""
    from secureboot_pq.device_state import load as load_state

    state_path = tmp_path / "state.json"
    state_path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_state(state_path)


def test_invalid_state_binary_file_raises_value_error(tmp_path: Path) -> None:
    """Un fichier d'état qui n'est pas de l'UTF-8 lève ValueError."""
    state_path = tmp_path / "state.json"
    state_path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValueError):
        load(state_path)


@pytest.mark.parametrize("version, min_epoch", [(-1, 0), (0, -1), (True, 0), (1.5, 0)])
def test_save_refuses_invalid_state(version: object, min_epoch: object, tmp_path: Path) -> None:
    """save refuse une version ou un min_epoch négatif, booléen ou non entier, sans rien écrire."""
    from secureboot_pq.device_state import DeviceState, save

    state_path = tmp_path / "state.json"
    with pytest.raises(ValueError):
        save(DeviceState(version=version, min_epoch=min_epoch), state_path)  # type: ignore[arg-type]
    assert not state_path.exists()


def test_save_failure_keeps_previous_state_and_no_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Échec de os.replace pendant save : l'ancien état reste lisible, aucun fichier temporaire."""
    from secureboot_pq import device_state
    from secureboot_pq.device_state import DeviceState, save

    state_path = tmp_path / "state.json"
    save(DeviceState(version=4, min_epoch=1), state_path)

    def failing_replace(*args: object) -> None:
        raise OSError("panne simulée")

    monkeypatch.setattr(device_state.os, "replace", failing_replace)
    with pytest.raises(OSError):
        save(DeviceState(version=9, min_epoch=2), state_path)
    monkeypatch.undo()
    assert load(state_path) == DeviceState(version=4, min_epoch=1)
    assert list(tmp_path.glob("*.tmp")) == []
