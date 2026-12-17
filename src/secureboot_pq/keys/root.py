"""Génération de la clé racine hors ligne (hybride Ed25519 + ML-DSA) et signatures racine."""

import argparse
from pathlib import Path
import struct
from typing import NamedTuple, Sequence

from secureboot_pq.crypto import ED25519, MLDSA44, MLDSA65, SignatureScheme
from secureboot_pq.crypto.hybrid import sign_hybrid, verify_hybrid

ROOT_LEVELS: dict[int, SignatureScheme] = {44: MLDSA44, 65: MLDSA65}
LEN_STRUCT = struct.Struct(">H")


class RootKeys(NamedTuple):
    """Clés privées de la racine et schéma ML-DSA de son niveau."""

    sk_ed: bytes
    sk_ml: bytes
    ml_scheme: SignatureScheme


def ml_scheme_for_pk(pk_ml: bytes) -> SignatureScheme | None:
    """Retourne le schéma ML-DSA correspondant à la taille de pk_ml, ou None."""
    for scheme in ROOT_LEVELS.values():
        if len(pk_ml) == scheme.pk_size:
            return scheme
    return None


def root_signatures_size(ml_scheme: SignatureScheme) -> int:
    """Taille des deux signatures racine avec leurs préfixes de longueur."""
    return 2 * LEN_STRUCT.size + ED25519.sig_size + ml_scheme.sig_size


def sign_with_root(root_keys: RootKeys, msg: bytes) -> bytes:
    """Signe msg en hybride et retourne sig_ed puis sig_ml, chacune préfixée de sa longueur."""
    sigs = sign_hybrid(root_keys.sk_ed, root_keys.sk_ml, msg, root_keys.ml_scheme)
    return b"".join(LEN_STRUCT.pack(len(sig)) + sig for sig in sigs)


def verify_root_signed(
    blob: bytes,
    body_len: int,
    root_pk_ed: bytes,
    root_pk_ml: bytes,
) -> bytes | None:
    """Vérifie corps + deux signatures racine ; retourne le corps si tout est valide, sinon None."""
    if not isinstance(blob, (bytes, bytearray)):
        return None
    if not isinstance(root_pk_ed, (bytes, bytearray)) or len(root_pk_ed) != ED25519.pk_size:
        return None
    if not isinstance(root_pk_ml, (bytes, bytearray)):
        return None
    ml_scheme = ml_scheme_for_pk(root_pk_ml)
    if ml_scheme is None:
        return None
    data = bytes(blob)
    if body_len < 0 or len(data) != body_len + root_signatures_size(ml_scheme):
        return None

    body = data[:body_len]
    offset = body_len
    sigs: list[bytes] = []
    for expected_len in (ED25519.sig_size, ml_scheme.sig_size):
        (sig_len,) = LEN_STRUCT.unpack_from(data, offset)
        offset += LEN_STRUCT.size
        if sig_len != expected_len:
            return None
        sigs.append(data[offset : offset + sig_len])
        offset += sig_len

    if not verify_hybrid(bytes(root_pk_ed), bytes(root_pk_ml), body, sigs, ml_scheme):
        return None
    return body


def generate_root(level: int) -> tuple[tuple[bytes, bytes], RootKeys]:
    """Génère une racine hybride Ed25519 + ML-DSA du niveau 44 ou 65."""
    if level not in ROOT_LEVELS:
        raise ValueError(f"Niveau de racine inconnu : {level} (attendu : 44 ou 65).")
    ml_scheme = ROOT_LEVELS[level]
    pk_ed, sk_ed = ED25519.keygen()
    pk_ml, sk_ml = ml_scheme.keygen()
    return (pk_ed, pk_ml), RootKeys(sk_ed, sk_ml, ml_scheme)


def load_root_pub(root_dir: Path) -> tuple[bytes, bytes]:
    """Lit ed.pub et ml.pub d'un dossier racine (FileNotFoundError si absents)."""
    return (root_dir / "ed.pub").read_bytes(), (root_dir / "ml.pub").read_bytes()


def load_root_keys(root_dir: Path) -> RootKeys:
    """Lit ed.key, ml.key et ml.pub d'un dossier racine ; le niveau vient de la taille de ml.pub."""
    ml_scheme = ml_scheme_for_pk((root_dir / "ml.pub").read_bytes())
    if ml_scheme is None:
        raise ValueError(f"ml.pub de taille inattendue dans {root_dir}.")
    return RootKeys(
        (root_dir / "ed.key").read_bytes(),
        (root_dir / "ml.key").read_bytes(),
        ml_scheme,
    )


def _cmd_keygen(level: int, out_dir: Path) -> int:
    """Écrit <out_dir>/root<level>/ avec ed.key, ed.pub, ml.key, ml.pub."""
    (pk_ed, pk_ml), keys = generate_root(level)
    target = out_dir / f"root{level}"
    target.mkdir(parents=True, exist_ok=True)
    files = {
        "ed.key": keys.sk_ed,
        "ed.pub": pk_ed,
        "ml.key": keys.sk_ml,
        "ml.pub": pk_ml,
    }
    for name, content in files.items():
        (target / name).write_bytes(content)
        print(f"{name} : {target / name}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI : python -m secureboot_pq.keys.root keygen --level {44,65} --out <dossier>."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.keys.root",
        description="Génération de la clé racine hors ligne (hybride).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="Génère une racine hybride.")
    keygen.add_argument("--level", required=True, type=int, choices=tuple(ROOT_LEVELS))
    keygen.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    return _cmd_keygen(args.level, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
