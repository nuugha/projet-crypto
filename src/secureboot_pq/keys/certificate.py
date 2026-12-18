"""Émission et vérification des certificats de clés de signature signés par la racine."""

import argparse
from pathlib import Path
import struct
import sys
from typing import Any, Sequence

from secureboot_pq.crypto import ED25519, MLDSA44, MLDSA65, SignatureScheme
from secureboot_pq.crypto.hybrid import VerifyReport
from secureboot_pq.errors import E_CERT, RefusError
from secureboot_pq.image_format import HYB_ED_MLDSA44, HYB_ED_MLDSA65
from secureboot_pq.keys.root import (
    RootKeys,
    load_root_keys,
    ml_scheme_for_pk,
    sign_with_root,
    verify_root_signed,
)

CERT_FIXED = struct.Struct(">IIB")  # key_id, epoch, alg

CERT_ML_SCHEMES: dict[int, SignatureScheme] = {
    HYB_ED_MLDSA44: MLDSA44,
    HYB_ED_MLDSA65: MLDSA65,
}


def _body_len(alg: int) -> int:
    """Taille du corps du certificat pour un alg hybride."""
    return CERT_FIXED.size + ED25519.pk_size + CERT_ML_SCHEMES[alg].pk_size


def issue_certificate(
    root_keys: RootKeys,
    key_id: int,
    epoch: int,
    alg: int,
    pk_ed: bytes,
    pk_ml: bytes,
) -> bytes:
    """Construit le corps (key_id, epoch, alg, pk_ed, pk_ml) puis ajoute les deux signatures racine."""
    if alg not in CERT_ML_SCHEMES:
        raise ValueError(f"alg {alg} non hybride : un certificat exige 4 ou 5.")
    ml_scheme = CERT_ML_SCHEMES[alg]
    if root_keys.ml_scheme is not ml_scheme:
        raise ValueError(
            f"Niveau de racine ({root_keys.ml_scheme.name}) différent de celui de l'alg {alg} ({ml_scheme.name})."
        )
    for value, name in ((key_id, "key_id"), (epoch, "epoch")):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"{name} hors plage uint32 : {value!r}.")
    if len(pk_ed) != ED25519.pk_size:
        raise ValueError(f"pk_ed de {len(pk_ed)} octets (attendu : {ED25519.pk_size}).")
    if len(pk_ml) != ml_scheme.pk_size:
        raise ValueError(f"pk_ml de {len(pk_ml)} octets (attendu : {ml_scheme.pk_size}).")

    body = CERT_FIXED.pack(key_id, epoch, alg) + bytes(pk_ed) + bytes(pk_ml)
    return body + sign_with_root(root_keys, body)


def verify_certificate(
    cert: bytes,
    root_pk_ed: bytes,
    root_pk_ml: bytes,
    report: VerifyReport | None = None,
) -> dict[str, Any]:
    """Vérifie un certificat ; retourne key_id, epoch, alg, pk_ed, pk_ml ou lève RefusError E_CERT.

    report (facultatif) reçoit le résultat de chaque signature racine (voir verify_hybrid).
    """
    if not isinstance(cert, (bytes, bytearray)) or len(cert) < CERT_FIXED.size:
        raise RefusError(E_CERT, "Certificat absent ou tronqué.")
    data = bytes(cert)
    key_id, epoch, alg = CERT_FIXED.unpack_from(data, 0)
    if alg not in CERT_ML_SCHEMES:
        raise RefusError(E_CERT, f"alg du certificat non hybride : {alg} (attendu : 4 ou 5).")
    root_ml_scheme = ml_scheme_for_pk(root_pk_ml) if isinstance(root_pk_ml, (bytes, bytearray)) else None
    if root_ml_scheme is not CERT_ML_SCHEMES[alg]:
        raise RefusError(E_CERT, "Niveau de la racine différent de celui de l'alg du certificat.")

    body_len = _body_len(alg)
    body = verify_root_signed(data, body_len, root_pk_ed, root_pk_ml, report)
    if body is None:
        raise RefusError(
            E_CERT, "Certificat de taille invalide ou non signé par la racine (Ed25519 et ML-DSA exigées)."
        )

    pk_ed_end = CERT_FIXED.size + ED25519.pk_size
    return {
        "key_id": key_id,
        "epoch": epoch,
        "alg": alg,
        "pk_ed": body[CERT_FIXED.size : pk_ed_end],
        "pk_ml": body[pk_ed_end:body_len],
    }


def _cmd_issue(root_dir: Path, signing_dir: Path, key_id: int, epoch: int, out: Path) -> int:
    """Émet un certificat pour la clé hybride de signing_dir (ed.pub, ml.pub)."""
    try:
        root_keys = load_root_keys(root_dir)
        pk_ed = (signing_dir / "ed.pub").read_bytes()
        pk_ml = (signing_dir / "ml.pub").read_bytes()
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    alg = next((a for a, s in CERT_ML_SCHEMES.items() if s.pk_size == len(pk_ml)), None)
    if alg is None:
        print(f"Erreur : ml.pub de taille inattendue dans {signing_dir}.", file=sys.stderr)
        return 1
    try:
        cert = issue_certificate(root_keys, key_id, epoch, alg, pk_ed, pk_ml)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(cert)
    print(f"Certificat écrit : {out} (key_id={key_id}, epoch={epoch}, alg={alg}, {len(cert)} octets)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI : python -m secureboot_pq.keys.certificate issue ..."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.keys.certificate",
        description="Émission d'un certificat de clé de signature par la racine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    issue = sub.add_parser("issue", help="Émet un certificat.")
    issue.add_argument("--root", required=True, type=Path)
    issue.add_argument("--signing-key", required=True, type=Path)
    issue.add_argument("--key-id", required=True, type=int)
    issue.add_argument("--epoch", required=True, type=int)
    issue.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    return _cmd_issue(args.root, args.signing_key, args.key_id, args.epoch, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
