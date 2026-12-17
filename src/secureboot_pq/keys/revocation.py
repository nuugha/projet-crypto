"""Création et vérification des messages de révocation signés par la racine et mise à jour de min_epoch."""

import argparse
import os
from pathlib import Path
import struct
import sys
from typing import Sequence

from secureboot_pq.device_state import DeviceState, load as load_state, save as save_state
from secureboot_pq.errors import E_CERT, RefusError
from secureboot_pq.keys.root import RootKeys, load_root_keys, sign_with_root, verify_root_signed

REVOKE_TAG = b"REVOKE"
EPOCH_STRUCT = struct.Struct(">I")
REVOKE_BODY_LEN = len(REVOKE_TAG) + EPOCH_STRUCT.size


def make_revocation(root_keys: RootKeys, new_min_epoch: int) -> bytes:
    """Construit b"REVOKE" + new_min_epoch (4 octets) suivi des deux signatures racine."""
    if isinstance(new_min_epoch, bool) or not isinstance(new_min_epoch, int):
        raise ValueError("new_min_epoch doit être un entier.")
    if not 0 <= new_min_epoch <= 0xFFFFFFFF:
        raise ValueError(f"new_min_epoch hors plage uint32 : {new_min_epoch}.")
    body = REVOKE_TAG + EPOCH_STRUCT.pack(new_min_epoch)
    return body + sign_with_root(root_keys, body)


def apply_revocation(
    blob: bytes,
    root_pk_ed: bytes,
    root_pk_ml: bytes,
    state_path: str | os.PathLike[str],
) -> int:
    """Vérifie la révocation et relève min_epoch ; lève RefusError E_CERT sans toucher l'état en cas d'échec."""
    body = verify_root_signed(blob, REVOKE_BODY_LEN, root_pk_ed, root_pk_ml)
    if body is None:
        raise RefusError(
            E_CERT, "Révocation mal formée ou non signée par la racine (Ed25519 et ML-DSA exigées)."
        )
    if body[: len(REVOKE_TAG)] != REVOKE_TAG:
        raise RefusError(E_CERT, "Message de révocation sans l'étiquette REVOKE.")
    (new_min_epoch,) = EPOCH_STRUCT.unpack_from(body, len(REVOKE_TAG))

    state = load_state(state_path)
    if new_min_epoch <= state.min_epoch:
        raise RefusError(
            E_CERT,
            f"new_min_epoch {new_min_epoch} inférieur ou égal au min_epoch actuel ({state.min_epoch}).",
        )
    save_state(DeviceState(version=state.version, min_epoch=new_min_epoch), state_path)
    return new_min_epoch


def _cmd_make(root_dir: Path, new_min_epoch: int, out: Path) -> int:
    """Écrit un message de révocation signé par la racine."""
    try:
        blob = make_revocation(load_root_keys(root_dir), new_min_epoch)
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"Révocation écrite : {out} (new_min_epoch={new_min_epoch}, {len(blob)} octets)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI : python -m secureboot_pq.keys.revocation make ..."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.keys.revocation",
        description="Création d'un message de révocation signé par la racine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("make", help="Crée un message de révocation.")
    make.add_argument("--root", required=True, type=Path)
    make.add_argument("--new-min-epoch", required=True, type=int)
    make.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    return _cmd_make(args.root, args.new_min_epoch, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
