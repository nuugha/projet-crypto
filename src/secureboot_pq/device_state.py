"""Mémoire non volatile simulée (load, save atomique) pour le compteur de version et min_epoch."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile

DEFAULT_STATE_PATH = Path("artifacts/device_state.json")


@dataclass
class DeviceState:
    """État persistant minimal de l'objet (compteur anti-retour et époque minimale)."""

    version: int = 0
    min_epoch: int = 0


def _validate_non_negative_int(value: object, field_name: str) -> int:
    """Vérifie qu'un champ lu depuis le JSON est un entier positif ou nul."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(
            f"Champ '{field_name}' invalide dans l'état de l'objet : {value!r}."
        )
    return value


def load(path: str | os.PathLike[str] = DEFAULT_STATE_PATH) -> DeviceState:
    """Charge l'état JSON depuis path, ou retourne les valeurs par défaut si absent."""
    target = Path(path)
    if not target.exists():
        return DeviceState()

    try:
        raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Fichier d'état JSON invalide ({target}) : {exc}."
        ) from exc

    if not isinstance(data, dict):
        raise ValueError("Le fichier d'état JSON doit contenir un objet.")

    for required_key in ("version", "min_epoch"):
        if required_key not in data:
            raise ValueError(
                f"Clé obligatoire '{required_key}' absente du fichier d'état ({target})."
            )

    version = _validate_non_negative_int(data["version"], "version")
    min_epoch = _validate_non_negative_int(data["min_epoch"], "min_epoch")
    return DeviceState(version=version, min_epoch=min_epoch)


def save(
    state: DeviceState,
    path: str | os.PathLike[str] = DEFAULT_STATE_PATH,
) -> None:
    """Enregistre l'état JSON de façon atomique via fichier temporaire et os.replace."""
    version = _validate_non_negative_int(state.version, "version")
    min_epoch = _validate_non_negative_int(state.min_epoch, "min_epoch")

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {"version": version, "min_epoch": min_epoch}
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=target.parent,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
