# ATTENTION : CODE VOLONTAIREMENT VULNÉRABLE (vérifie la signature sur le contenu seul).
"""Bootloader naïf volontairement vulnérable : vérifie contenu, SHA-256 et version sans signature d'en-tête."""

import hashlib
import os
from pathlib import Path

from secureboot_pq.crypto import ED25519
from secureboot_pq.device_state import DeviceState, load, save
from secureboot_pq.errors import E_HASH, E_SIG, FormatError
from secureboot_pq.image_format import unpack_image


def boot_naive(
    blob: bytes,
    pk: bytes,
    state_path: str | os.PathLike[str],
    slot_path: str | os.PathLike[str],
) -> tuple[bool, str]:
    """Vérifie une image naïve et l'installe si valide (vulnérable à la modification d'en-tête M2)."""
    try:
        parsed = unpack_image(blob)
    except FormatError as exc:
        return False, f"{exc.code} : {exc.message}"

    payload: bytes = parsed["payload"]
    expected_sha256: bytes = parsed["sha256"]
    sigs: list[bytes] = parsed["sigs"]
    version: int = parsed["version"]

    if hashlib.sha256(payload).digest() != expected_sha256:
        return False, f"{E_HASH} : empreinte SHA-256 du contenu invalide"

    if len(sigs) != 1 or not ED25519.verify(pk, payload, sigs[0]):
        return False, f"{E_SIG} : signature Ed25519 sur le contenu invalide"

    state = load(state_path)
    if version <= state.version:
        return False, f"version {version} <= {state.version}"

    slot = Path(slot_path)
    slot.parent.mkdir(parents=True, exist_ok=True)
    slot.write_bytes(payload)
    save(DeviceState(version=version, min_epoch=state.min_epoch), state_path)
    return True, f"version {version}"
