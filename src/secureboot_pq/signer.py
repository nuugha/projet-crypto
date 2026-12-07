"""Outil constructeur en ligne de commande pour générer des clés et signer des images firmware."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Sequence

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.crypto import SignatureScheme
from secureboot_pq.image_format import (
    ED25519,
    MLDSA44,
    MLDSA65,
    pack_header,
    pack_image,
)

DEFAULT_PUBLISHED_PATH = Path("artifacts/published.json")

ALG_NAME_TO_ID: dict[str, int] = {
    "ED25519": ED25519,
    "MLDSA44": MLDSA44,
    "MLDSA65": MLDSA65,
}

ALG_ID_TO_SCHEME: dict[int, SignatureScheme] = {
    ED25519: SCHEME_ED25519,
    MLDSA44: SCHEME_MLDSA44,
    MLDSA65: SCHEME_MLDSA65,
}


def sign_image(firmware: bytes, version: int, alg: int, sk: bytes) -> bytes:
    """Construit l'en-tête de 46 octets, le signe avec sk et retourne l'image assemblée."""
    if alg not in ALG_ID_TO_SCHEME:
        raise ValueError(
            f"Algorithme non pris en charge par sign_image à cette étape : {alg}."
        )
    scheme = ALG_ID_TO_SCHEME[alg]
    header = pack_header(alg=alg, version=version, payload=firmware, fmt=1)
    signature = scheme.sign(sk, header)
    return pack_image(header, firmware, [signature])


def _load_last_published_version(published_path: Path) -> int | None:
    """Lit la dernière version publiée depuis published.json, ou None si absent."""
    if not published_path.exists():
        return None
    try:
        data = json.loads(published_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Fichier {published_path} invalide : {exc}.") from exc
    if not isinstance(data, dict) or "last_version" not in data:
        raise ValueError(f"Champ 'last_version' absent dans {published_path}.")
    last_ver = data["last_version"]
    if isinstance(last_ver, bool) or not isinstance(last_ver, int) or last_ver < 0:
        raise ValueError(f"Valeur 'last_version' invalide : {last_ver!r}.")
    return last_ver


def _save_last_published_version(published_path: Path, version: int) -> None:
    """Enregistre de façon atomique la dernière version publiée dans published.json."""
    published_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{published_path.name}.",
        suffix=".tmp",
        dir=published_path.parent,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"last_version": version}, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, published_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _cmd_keygen(alg_name: str, out_dir: Path) -> int:
    """Génère une paire de clés et l'écrit dans <out_dir>/<alg>/signing.{key,pub}."""
    alg_id = ALG_NAME_TO_ID[alg_name]
    scheme = ALG_ID_TO_SCHEME[alg_id]
    pk, sk = scheme.keygen()

    target_dir = out_dir / alg_name.lower()
    target_dir.mkdir(parents=True, exist_ok=True)
    sk_path = target_dir / "signing.key"
    pk_path = target_dir / "signing.pub"

    sk_path.write_bytes(sk)
    pk_path.write_bytes(pk)

    print(f"Clé privée : {sk_path}")
    print(f"Clé publique : {pk_path}")
    return 0


def _cmd_sign(
    firmware_path: Path,
    version: int,
    alg_name: str,
    key_dir: Path,
    out_path: Path,
    published_path: Path | None = None,
) -> int:
    """Lit le firmware, vérifie la version publiée, signe l'image et la sauvegarde."""
    resolved_published_path = (
        DEFAULT_PUBLISHED_PATH if published_path is None else published_path
    )
    if version < 0 or version > 0xFFFFFFFF:
        print(
            f"Erreur : version {version} hors plage uint32 (0..4294967295).",
            file=sys.stderr,
        )
        return 1

    if not firmware_path.is_file():
        print(f"Erreur : fichier firmware introuvable : {firmware_path}", file=sys.stderr)
        return 1

    sk_path = key_dir / "signing.key"
    if not sk_path.is_file():
        print(f"Erreur : clé privée introuvable : {sk_path}", file=sys.stderr)
        return 1

    try:
        last_version = _load_last_published_version(resolved_published_path)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1

    if last_version is not None and version < last_version:
        print(
            f"Refus de signature : la version {version} est inférieure à la dernière version publiée ({last_version}).",
            file=sys.stderr,
        )
        return 1

    firmware = firmware_path.read_bytes()
    sk = sk_path.read_bytes()
    alg_id = ALG_NAME_TO_ID[alg_name]

    try:
        image_blob = sign_image(firmware=firmware, version=version, alg=alg_id, sk=sk)
    except (ValueError, TypeError) as exc:
        print(f"Erreur lors de la signature : {exc}", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(image_blob)
    _save_last_published_version(resolved_published_path, version)
    print(f"Image signée écrite : {out_path} (alg={alg_name}, version={version})")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """Construit l'analyseur d'arguments CLI pour signer.py."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.signer",
        description="Outil constructeur SecureBoot-PQ : génération de clés et signature d'images.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen_parser = subparsers.add_parser("keygen", help="Génère une paire de clés de signature.")
    keygen_parser.add_argument(
        "--alg",
        required=True,
        choices=tuple(ALG_NAME_TO_ID.keys()),
        help="Algorithme de signature.",
    )
    keygen_parser.add_argument(
        "--out",
        required=True,
        type=Path,
        help="Dossier de destination des clés.",
    )

    sign_parser = subparsers.add_parser("sign", help="Signe un fichier firmware.")
    sign_parser.add_argument("--firmware", required=True, type=Path, help="Fichier firmware brut.")
    sign_parser.add_argument("--version", required=True, type=int, help="Version entière du firmware.")
    sign_parser.add_argument(
        "--alg",
        required=True,
        choices=tuple(ALG_NAME_TO_ID.keys()),
        help="Algorithme de signature.",
    )
    sign_parser.add_argument(
        "--key",
        required=True,
        type=Path,
        help="Dossier contenant signing.key.",
    )
    sign_parser.add_argument("--out", required=True, type=Path, help="Fichier image de sortie.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI de secureboot_pq.signer."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args.alg, args.out)
    if args.command == "sign":
        return _cmd_sign(args.firmware, args.version, args.alg, args.key, args.out)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
