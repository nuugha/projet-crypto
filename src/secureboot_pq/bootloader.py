"""Chargeur côté objet vérifiant format, politique, certificat, signatures, empreinte et version avant installation."""

import argparse
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from typing import Sequence

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.crypto import SignatureScheme
from secureboot_pq.device_state import (
    DEFAULT_STATE_PATH,
    DeviceState,
    load as load_state,
    save as save_state,
)
from secureboot_pq.errors import (
    E_ALG,
    E_CERT,
    E_FORMAT,
    E_HASH,
    E_SIG,
    E_VERSION,
    FormatError,
)
from secureboot_pq.image_format import (
    ED25519,
    FMT_WITH_CERT,
    MLDSA44,
    MLDSA65,
    unpack_image,
)

DEFAULT_SLOT_PATH = Path("artifacts/slot.bin")

SINGLE_SCHEMES: dict[int, SignatureScheme] = {
    ED25519: SCHEME_ED25519,
    MLDSA44: SCHEME_MLDSA44,
    MLDSA65: SCHEME_MLDSA65,
}


def _write_slot_atomic(slot_path: Path, payload: bytes) -> None:
    """Écrit le contenu du firmware de façon atomique dans slot_path."""
    slot_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{slot_path.name}.",
        suffix=".tmp",
        dir=slot_path.parent,
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, slot_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def boot(
    blob: bytes,
    pk: bytes,
    state_path: str | os.PathLike[str],
    slot_path: str | os.PathLike[str],
    policy: str = "any",
) -> tuple[bool, str, str]:
    """Vérifie une image signée et l'installe si toutes les vérifications réussissent."""
    # (1) Analyse stricte du format binaire
    try:
        parsed = unpack_image(blob)
    except FormatError as exc:
        return False, E_FORMAT, exc.message

    alg: int = parsed["alg"]
    fmt: int = parsed["fmt"]
    header: bytes = parsed["header"]
    payload: bytes = parsed["payload"]
    expected_sha256: bytes = parsed["sha256"]
    sigs: list[bytes] = parsed["sigs"]
    version: int = parsed["version"]

    # (2) Politique d'algorithme autorisé
    if policy == "hybrid":
        return (
            False,
            E_ALG,
            "Politique 'hybrid' non encore activée (hybride implémenté à l'étape 5).",
        )
    if policy != "any":
        return False, E_ALG, f"Politique inconnue : {policy!r}."
    if alg not in SINGLE_SCHEMES:
        return (
            False,
            E_ALG,
            f"Algorithme {alg} non autorisé par la politique 'any' (attendu : 1, 2 ou 3).",
        )

    # (3) Certificat non pris en charge avant l'étape 6
    if fmt == FMT_WITH_CERT or parsed["cert"] is not None:
        return (
            False,
            E_CERT,
            "Image avec certificat (fmt=2) non prise en charge à cette étape.",
        )

    # (4) Signature unique de la taille attendue, valide sur l'en-tête de 46 octets
    scheme = SINGLE_SCHEMES[alg]
    if len(sigs) != 1:
        return (
            False,
            E_SIG,
            f"Nombre de signatures invalide pour {scheme.name} : {len(sigs)} (attendu : 1).",
        )
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != scheme.pk_size:
        got_pk_len = len(pk) if isinstance(pk, (bytes, bytearray)) else type(pk).__name__
        return (
            False,
            E_SIG,
            f"Taille de clé publique invalide pour {scheme.name} : {got_pk_len} (attendu : {scheme.pk_size}).",
        )
    sig = sigs[0]
    if len(sig) != scheme.sig_size:
        return (
            False,
            E_SIG,
            f"Taille de signature invalide pour {scheme.name} : {len(sig)} (attendu : {scheme.sig_size}).",
        )
    if not scheme.verify(bytes(pk), header, sig):
        return (
            False,
            E_SIG,
            f"Signature {scheme.name} invalide sur l'en-tête de 46 octets.",
        )

    # (5) Vérification de l'empreinte SHA-256 du contenu
    actual_sha256 = hashlib.sha256(payload).digest()
    if actual_sha256 != expected_sha256:
        return (
            False,
            E_HASH,
            "Le SHA-256 du contenu ne correspond pas au champ sha256 de l'en-tête.",
        )

    # (6) Compteur anti-retour monotone
    state = load_state(state_path)
    if version <= state.version:
        return (
            False,
            E_VERSION,
            f"Version {version} inférieure ou égale au compteur actuel ({state.version}).",
        )

    # (7) Installation atomique du contenu puis mise à jour du compteur
    _write_slot_atomic(Path(slot_path), payload)
    save_state(DeviceState(version=version, min_epoch=state.min_epoch), state_path)
    return True, "", f"v{version}"


def _build_parser() -> argparse.ArgumentParser:
    """Construit l'analyseur d'arguments CLI pour bootloader.py."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.bootloader",
        description="Chargeur SecureBoot-PQ côté objet.",
    )
    parser.add_argument("--image", required=True, type=Path, help="Chemin vers l'image signée.")
    parser.add_argument(
        "--pubkey",
        required=True,
        type=Path,
        help="Dossier contenant signing.pub.",
    )
    parser.add_argument(
        "--state",
        default=DEFAULT_STATE_PATH,
        type=Path,
        help="Fichier JSON d'état de l'objet (défaut : artifacts/device_state.json).",
    )
    parser.add_argument(
        "--slot",
        default=DEFAULT_SLOT_PATH,
        type=Path,
        help="Emplacement d'installation du firmware (défaut : artifacts/slot.bin).",
    )
    parser.add_argument(
        "--policy",
        default="any",
        choices=("any", "hybrid"),
        help="Politique d'algorithme accepté.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI de secureboot_pq.bootloader."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.image.is_file():
        print(f"REFUS {E_FORMAT} : fichier image introuvable ({args.image}).")
        return 1

    pk_path = args.pubkey / "signing.pub"
    if not pk_path.is_file():
        print(f"REFUS {E_SIG} : clé publique introuvable ({pk_path}).")
        return 1

    blob = args.image.read_bytes()
    pk = pk_path.read_bytes()

    try:
        ok, code, message = boot(
            blob=blob,
            pk=pk,
            state_path=args.state,
            slot_path=args.slot,
            policy=args.policy,
        )
    except ValueError as exc:
        print(f"REFUS {E_FORMAT} : état de l'objet invalide ({exc}).")
        return 1

    if ok:
        print(f"ACCEPTÉ {message}")
        return 0
    print(f"REFUS {code} : {message}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
