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


TRACE_EQUIVALENCE_ENV = "SBPQ_TRACE_EQUIVALENCE"


def _install_trace_equivalence() -> None:
    """Remplace boot() par une version qui l'exécute sans trace (sur une copie) puis avec trace.

    Activé seulement par la variable d'environnement SBPQ_TRACE_EQUIVALENCE=1 (voir
    tests/test_trace.py) : toute la suite existante vérifie alors que la trace ne change
    ni la décision, ni le code, ni le message, ni les fichiers écrits.
    """
    import shutil
    import tempfile

    from secureboot_pq import bootloader

    real_boot = bootloader.boot

    def _snapshot(path: Path) -> bytes | None:
        """Contenu d'un fichier, ou None s'il n'existe pas."""
        return path.read_bytes() if path.is_file() else None

    def checked_boot(blob, pk, state_path, slot_path, policy="hybrid", root_pk=None, trace=None):
        if trace is not None:
            return real_boot(blob, pk, state_path, slot_path, policy, root_pk, trace)
        state_path, slot_path = Path(state_path), Path(slot_path)
        with tempfile.TemporaryDirectory() as tmp:
            ref_state, ref_slot = Path(tmp) / "state.json", Path(tmp) / "slot.bin"
            if state_path.is_file():
                shutil.copyfile(state_path, ref_state)
            if slot_path.is_file():
                shutil.copyfile(slot_path, ref_slot)
            try:
                reference = ("retour", real_boot(blob, pk, ref_state, ref_slot, policy, root_pk))
            except Exception as exc:  # comparé au résultat avec trace
                reference = ("exception", type(exc))

            def recorder(number: int, name: str, result: str, details: dict) -> None:
                if not (
                    isinstance(number, int)
                    and isinstance(name, str)
                    and result in ("OK", "ÉCHEC", "INFO")
                    and isinstance(details, dict)
                    and all(isinstance(k, str) and isinstance(v, str) for k, v in details.items())
                ):
                    raise AssertionError(f"Événement de trace mal formé : {number!r} {name!r}")

            try:
                traced = real_boot(blob, pk, state_path, slot_path, policy, root_pk, recorder)
            except Exception as exc:
                if reference != ("exception", type(exc)):
                    raise AssertionError(
                        f"Trace : exception {type(exc).__name__}, sans trace : {reference}"
                    ) from exc
                raise
            if reference != ("retour", traced):
                raise AssertionError(f"Trace : {traced}, sans trace : {reference}")
            if _snapshot(ref_state) != _snapshot(state_path) or _snapshot(ref_slot) != _snapshot(slot_path):
                raise AssertionError("Trace : état ou slot écrits différemment.")
            return traced

    bootloader.boot = checked_boot


if os.environ.get(TRACE_EQUIVALENCE_ENV) == "1":
    _install_trace_equivalence()
