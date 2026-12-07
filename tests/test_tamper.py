"""Tests T06 à T08 sur la détection des altérations du contenu, de l'en-tête et des signatures."""

from pathlib import Path

import pytest

from secureboot_pq.bootloader import boot
from secureboot_pq.device_state import DeviceState, load
from secureboot_pq.errors import E_FORMAT, E_HASH, E_SIG
from secureboot_pq.image_format import ED25519, HEADER_SIZE, MLDSA44
from secureboot_pq.signer import sign_image


def _setup_installed_v5(
    alg: int,
    pk: bytes,
    sk: bytes,
    state_path: Path,
    slot_path: Path,
) -> tuple[bytes, DeviceState]:
    """Installe une image v5 valide pour vérifier l'immuabilité en cas de refus (T11)."""
    initial_fw = b"VALID-V5-FIRMWARE-IN-SLOT"
    img_v5 = sign_image(initial_fw, version=5, alg=alg, sk=sk)
    ok, _, _ = boot(img_v5, pk, state_path, slot_path, policy="any")
    assert ok is True
    return slot_path.read_bytes(), load(state_path)


def _assert_state_and_slot_unchanged(
    slot_path: Path,
    state_path: Path,
    expected_slot: bytes,
    expected_state: DeviceState,
) -> None:
    """Vérifie (T11) que le slot et l'état de l'objet n'ont pas changé après refus."""
    assert slot_path.read_bytes() == expected_slot
    assert load(state_path) == expected_state


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t06_tampered_payload_gives_e_hash(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T06 : modifier un octet du contenu produit E_HASH et laisse slot/état inchangés."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[HEADER_SIZE] ^= 0x01

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code == E_HASH
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t07_tampered_header_version_gives_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T07 : modifier un octet du champ version (offset 6..9) donne E_SIG."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[9] ^= 0x01

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code == E_SIG
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t07_tampered_header_alg_gives_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T07 : modifier le champ alg (offset 5) vers un autre algorithme autorisé donne E_SIG."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[5] = MLDSA44 if alg == ED25519 else ED25519

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code == E_SIG
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t07_tampered_header_sha256_gives_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T07 : modifier un octet du champ sha256 (offset 14..45) donne E_SIG."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[14] ^= 0x01

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code == E_SIG
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t07_tampered_header_size_gives_e_format_or_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T07 : modifier un octet du champ size (offset 10..13) donne E_FORMAT ou E_SIG."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[13] ^= 0x01

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code in (E_FORMAT, E_SIG)
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)


@pytest.mark.parametrize("alg", [ED25519, MLDSA44])
def test_t08_tampered_signature_gives_e_sig(
    alg: int,
    single_alg_keys: dict[int, tuple[bytes, bytes]],
    sample_firmware: bytes,
    device_paths: tuple[Path, Path],
) -> None:
    """T08 : modifier un octet de la signature donne E_SIG et laisse slot/état inchangés."""
    pk, sk = single_alg_keys[alg]
    state_path, slot_path = device_paths
    expected_slot, expected_state = _setup_installed_v5(alg, pk, sk, state_path, slot_path)

    img_v6 = bytearray(sign_image(sample_firmware, version=6, alg=alg, sk=sk))
    img_v6[-1] ^= 0x01

    ok, code, _ = boot(bytes(img_v6), pk, state_path, slot_path, policy="any")
    assert ok is False
    assert code == E_SIG
    _assert_state_and_slot_unchanged(slot_path, state_path, expected_slot, expected_state)
