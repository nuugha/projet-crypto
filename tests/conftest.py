"""Fixtures pytest partagées : clés, firmware aléatoire et état d'objet vierge."""

import os
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secureboot_pq.crypto import SCHEMES
from secureboot_pq.image_format import ED25519, MLDSA44, MLDSA65

ALG_ID_TO_NAME: dict[int, str] = {
    ED25519: "ED25519",
    MLDSA44: "MLDSA44",
    MLDSA65: "MLDSA65",
}


@pytest.fixture(scope="session")
def single_alg_keys() -> dict[int, tuple[bytes, bytes]]:
    """Génère une paire de clés par algorithme simple une seule fois par session."""
    return {
        alg_id: SCHEMES[name].keygen()
        for alg_id, name in ALG_ID_TO_NAME.items()
    }


@pytest.fixture
def sample_firmware() -> bytes:
    """Fournit un contenu firmware aléatoire de 256 octets."""
    return os.urandom(256)


@pytest.fixture
def device_paths(tmp_path: Path) -> tuple[Path, Path]:
    """Fournit des chemins vierges (state_path, slot_path) isolés par test."""
    return tmp_path / "device_state.json", tmp_path / "slot.bin"
