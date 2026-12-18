"""Outil constructeur en ligne de commande pour générer des clés et signer des images firmware."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from time import perf_counter
from typing import Sequence

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.crypto import SignatureScheme
from secureboot_pq.crypto.hybrid import sign_hybrid
from secureboot_pq.image_format import (
    ED25519,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    MLDSA44,
    MLDSA65,
    pack_header,
    pack_image,
    unpack_image,
)
from secureboot_pq.trace import (
    OK,
    TraceFn,
    abbrev,
    alg_label,
    console_trace,
    duration_ms,
    header_fields,
    layout_details,
    preview,
)

DEFAULT_PUBLISHED_PATH = Path("artifacts/published.json")

ALG_NAME_TO_ID: dict[str, int] = {
    "ED25519": ED25519,
    "MLDSA44": MLDSA44,
    "MLDSA65": MLDSA65,
    "HYB_ED_MLDSA44": HYB_ED_MLDSA44,
    "HYB_ED_MLDSA65": HYB_ED_MLDSA65,
}

ALG_ID_TO_SCHEME: dict[int, SignatureScheme] = {
    ED25519: SCHEME_ED25519,
    MLDSA44: SCHEME_MLDSA44,
    MLDSA65: SCHEME_MLDSA65,
}

HYB_ALG_ID_TO_ML_SCHEME: dict[int, SignatureScheme] = {
    HYB_ED_MLDSA44: SCHEME_MLDSA44,
    HYB_ED_MLDSA65: SCHEME_MLDSA65,
}


def _span(start: int, length: int) -> str:
    """Position d'un champ, par exemple « octets  6 à  9 » ou « octet   4 »."""
    if length == 1:
        return f"octet   {start:>2}"
    return f"octets {start:>2} à {start + length - 1:>2}"


def _trace_signature(
    trace: TraceFn,
    index: int,
    total: int,
    scheme: SignatureScheme,
    sig: bytes,
    seconds: float,
) -> None:
    """Signale une signature produite (jamais la clé privée)."""
    trace(5, f"Signature {index}/{total} : {scheme.name}", OK, {
        "algorithme": scheme.name,
        "taille de la clé publique associée": f"{scheme.pk_size} octets",
        "taille de la signature": f"{len(sig)} octets",
        "signature": abbrev(sig),
        "durée": duration_ms(seconds),
    })


def _trace_layout(trace: TraceFn, image: bytes) -> None:
    """Signale les positions de chaque bloc, relevées par unpack_image sur l'image produite."""
    details = layout_details(unpack_image(image)["layout"])
    details["taille de l'image écrite"] = f"{len(image)} octets"
    trace(6, "Assemblage de l'image", OK, details)


def sign_image(
    firmware: bytes,
    version: int,
    alg: int,
    sk: bytes | tuple[bytes, bytes],
    cert: bytes | None = None,
    trace: TraceFn | None = None,
) -> bytes:
    """Construit l'en-tête de 46 octets (fmt 2 si cert), le signe (simple ou hybride) et retourne l'image.

    trace (facultatif) est appelée à chaque étape avec (numéro, nom, résultat, détails) ;
    elle ne reçoit jamais la clé privée et ne change pas l'image produite.
    """
    fmt = 1 if cert is None else 2
    if trace is not None and isinstance(firmware, (bytes, bytearray)):
        trace(1, "Lecture du firmware", OK, {
            "taille": f"{len(firmware)} octets",
            "contenu": preview(firmware),
            "début en hexadécimal": bytes(firmware[:8]).hex(" "),
        })
    header = pack_header(alg=alg, version=version, payload=firmware, fmt=fmt)

    if trace is not None:
        fields = header_fields(header)
        sha_hex = next(shown for _, _, name, _, shown in fields if name == "sha256")
        trace(2, "Calcul du SHA-256 du contenu", OK, {
            "sha256": sha_hex,
            "rôle": "lie le contenu à l'en-tête : signer l'en-tête revient à signer le contenu",
        })
        dump = {
            _span(start, length) + f" {name}": raw if name == "sha256" else f"{raw}  = {shown}"
            for start, length, name, raw, shown in fields
        }
        dump["en-tête complet"] = header.hex(" ")
        trace(3, f"Construction de l'en-tête ({len(header)} octets)", OK, dump)
        trace(4, "Message signé", OK, {
            "message": f"les {len(header)} octets de l'en-tête",
            "algorithme": alg_label(alg),
            "certificat": "aucun (fmt=1)" if cert is None else f"{len(cert)} octets (fmt=2), non signé ici : il est signé par la racine",
        })

    if alg in ALG_ID_TO_SCHEME:
        if not isinstance(sk, (bytes, bytearray)):
            raise TypeError("sk doit être de type bytes pour un algorithme simple.")
        scheme = ALG_ID_TO_SCHEME[alg]
        t0 = perf_counter()
        sigs = [scheme.sign(bytes(sk), header)]
        elapsed = perf_counter() - t0
        image = pack_image(header, firmware, sigs, cert)
        if trace is not None:
            _trace_signature(trace, 1, 1, scheme, sigs[0], elapsed)
            _trace_layout(trace, image)
        return image

    if alg in HYB_ALG_ID_TO_ML_SCHEME:
        if not isinstance(sk, (tuple, list)) or len(sk) != 2:
            raise TypeError(
                "sk doit être un couple (sk_ed, sk_ml) pour un algorithme hybride."
            )
        sk_ed, sk_ml = sk[0], sk[1]
        if not isinstance(sk_ed, (bytes, bytearray)) or not isinstance(
            sk_ml, (bytes, bytearray)
        ):
            raise TypeError("sk_ed et sk_ml doivent être de type bytes.")
        ml_scheme = HYB_ALG_ID_TO_ML_SCHEME[alg]
        produced: list[tuple[str, bytes, float]] = []

        def _report(name: str, sig: bytes, seconds: float) -> None:
            """Note chaque signature réellement produite par sign_hybrid."""
            produced.append((name, sig, seconds))

        sigs = sign_hybrid(bytes(sk_ed), bytes(sk_ml), header, ml_scheme, _report)
        image = pack_image(header, firmware, sigs, cert)
        if trace is not None:
            schemes = {SCHEME_ED25519.name: SCHEME_ED25519, ml_scheme.name: ml_scheme}
            for index, (name, sig, seconds) in enumerate(produced, start=1):
                _trace_signature(trace, index, len(produced), schemes[name], sig, seconds)
            _trace_layout(trace, image)
        return image

    raise ValueError(f"Algorithme non pris en charge : {alg}.")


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
    """Génère les clés (simple ou hybride) dans <out_dir>/<alg>/."""
    alg_id = ALG_NAME_TO_ID[alg_name]
    target_dir = out_dir / alg_name.lower()
    target_dir.mkdir(parents=True, exist_ok=True)

    if alg_id in HYB_ALG_ID_TO_ML_SCHEME:
        ml_scheme = HYB_ALG_ID_TO_ML_SCHEME[alg_id]
        pk_ed, sk_ed = SCHEME_ED25519.keygen()
        pk_ml, sk_ml = ml_scheme.keygen()

        ed_sk_path = target_dir / "ed.key"
        ed_pk_path = target_dir / "ed.pub"
        ml_sk_path = target_dir / "ml.key"
        ml_pk_path = target_dir / "ml.pub"

        ed_sk_path.write_bytes(sk_ed)
        ed_pk_path.write_bytes(pk_ed)
        ml_sk_path.write_bytes(sk_ml)
        ml_pk_path.write_bytes(pk_ml)

        print(f"Clé privée Ed25519 : {ed_sk_path}")
        print(f"Clé publique Ed25519 : {ed_pk_path}")
        print(f"Clé privée ML-DSA : {ml_sk_path}")
        print(f"Clé publique ML-DSA : {ml_pk_path}")
        return 0

    scheme = ALG_ID_TO_SCHEME[alg_id]
    pk, sk = scheme.keygen()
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
    cert_path: Path | None = None,
    verbose: bool = False,
) -> int:
    """Lit le firmware, vérifie la version publiée, signe l'image (avec certificat éventuel) et la sauvegarde."""
    trace = console_trace() if verbose else None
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
    if trace is not None:
        trace(0, "Version publiée", OK, {
            "règle": "la version signée ne doit pas être inférieure à la dernière version publiée",
            "version demandée": str(version),
            "dernière version publiée": "aucune" if last_version is None else str(last_version),
        })

    alg_id = ALG_NAME_TO_ID[alg_name]
    sk: bytes | tuple[bytes, bytes]
    if alg_id in HYB_ALG_ID_TO_ML_SCHEME:
        ed_sk_path = key_dir / "ed.key"
        ml_sk_path = key_dir / "ml.key"
        if not ed_sk_path.is_file() or not ml_sk_path.is_file():
            print(
                f"Erreur : clés privées hybrides introuvables dans {key_dir} (ed.key et ml.key attendus).",
                file=sys.stderr,
            )
            return 1
        sk = (ed_sk_path.read_bytes(), ml_sk_path.read_bytes())
    else:
        sk_path = key_dir / "signing.key"
        if not sk_path.is_file():
            print(f"Erreur : clé privée introuvable : {sk_path}", file=sys.stderr)
            return 1
        sk = sk_path.read_bytes()

    cert: bytes | None = None
    if cert_path is not None:
        if not cert_path.is_file():
            print(f"Erreur : certificat introuvable : {cert_path}", file=sys.stderr)
            return 1
        cert = cert_path.read_bytes()

    firmware = firmware_path.read_bytes()
    try:
        image_blob = sign_image(
            firmware=firmware, version=version, alg=alg_id, sk=sk, cert=cert, trace=trace
        )
    except (ValueError, TypeError) as exc:
        print(f"Erreur lors de la signature : {exc}", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(image_blob)
    _save_last_published_version(resolved_published_path, version)
    if trace is not None:
        trace(7, "Écriture du fichier", OK, {
            "fichier": out_path.as_posix(),
            "taille écrite": f"{len(image_blob)} octets",
            "version publiée enregistrée": str(version),
        })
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
        help="Dossier contenant signing.key (ou ed.key et ml.key).",
    )
    sign_parser.add_argument("--out", required=True, type=Path, help="Fichier image de sortie.")
    sign_parser.add_argument(
        "--cert",
        type=Path,
        default=None,
        help="Certificat à embarquer : produit une image fmt=2.",
    )
    sign_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Affiche chaque étape : SHA-256, en-tête annoté, signatures, positions des blocs.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI de secureboot_pq.signer."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args.alg, args.out)
    if args.command == "sign":
        return _cmd_sign(
            args.firmware, args.version, args.alg, args.key, args.out,
            cert_path=args.cert, verbose=args.verbose,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
