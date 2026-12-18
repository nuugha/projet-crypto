"""Chargeur côté objet vérifiant format, politique, certificat, signatures, empreinte et version avant installation."""

import argparse
import hashlib
import os
from pathlib import Path
import tempfile
from time import perf_counter
from typing import Sequence

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.crypto import SignatureScheme
from secureboot_pq.crypto.hybrid import verify_hybrid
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
    E_REVOKED,
    E_SIG,
    E_VERSION,
    FormatError,
    RefusError,
)
from secureboot_pq.keys.certificate import verify_certificate
from secureboot_pq.keys.revocation import apply_revocation
from secureboot_pq.image_format import (
    ED25519,
    FMT_WITH_CERT,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    MLDSA44,
    MLDSA65,
    unpack_image,
)
from secureboot_pq.trace import (
    ECHEC,
    INFO,
    NOT_EXECUTED,
    OK,
    TraceFn,
    abbrev,
    alg_label,
    console_trace,
    duration_ms,
    layout_details,
    preview,
)

DEFAULT_SLOT_PATH = Path("artifacts/slot.bin")

SINGLE_SCHEMES: dict[int, SignatureScheme] = {
    ED25519: SCHEME_ED25519,
    MLDSA44: SCHEME_MLDSA44,
    MLDSA65: SCHEME_MLDSA65,
}

HYBRID_ML_SCHEMES: dict[int, SignatureScheme] = {
    HYB_ED_MLDSA44: SCHEME_MLDSA44,
    HYB_ED_MLDSA65: SCHEME_MLDSA65,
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


def _verify_single_signature(
    alg: int,
    pk: bytes | tuple[bytes, bytes] | None,
    header: bytes,
    sigs: list[bytes],
    info: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Vérifie une signature unique sur l'en-tête pour ED25519, MLDSA44 ou MLDSA65.

    info (facultatif) reçoit les valeurs comparées pour la trace ; il n'influence pas le résultat.
    """
    scheme = SINGLE_SCHEMES[alg]
    if info is not None:
        info["signatures attendues"] = f"1 : {scheme.name} ({scheme.sig_size} octets)"
        info["signatures reçues"] = _sig_sizes(sigs)
        info["clé publique"] = f"{scheme.name} {abbrev(pk)}"
    if len(sigs) != 1:
        return (
            False,
            f"Nombre de signatures invalide pour {scheme.name} : {len(sigs)} (attendu : 1).",
        )
    if pk is None:
        return (
            False,
            f"Clé publique {scheme.name} absente (signing.pub attendu).",
        )
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != scheme.pk_size:
        got_pk_len = len(pk) if isinstance(pk, (bytes, bytearray)) else type(pk).__name__
        return (
            False,
            f"Taille de clé publique invalide pour {scheme.name} : {got_pk_len} (attendu : {scheme.pk_size}).",
        )
    sig = sigs[0]
    if len(sig) != scheme.sig_size:
        return (
            False,
            f"Taille de signature invalide pour {scheme.name} : {len(sig)} (attendu : {scheme.sig_size}).",
        )
    t0 = perf_counter()
    sig_valid = scheme.verify(bytes(pk), header, sig)
    elapsed = perf_counter() - t0
    if info is not None:
        info[f"signature {scheme.name}"] = (
            f"{'valide' if sig_valid else 'INVALIDE'} ({abbrev(sig)}) en {duration_ms(elapsed)}"
        )
    if not sig_valid:
        return (
            False,
            f"Signature {scheme.name} invalide sur l'en-tête de 46 octets.",
        )
    return True, ""


def _verify_hybrid_signatures(
    alg: int,
    pk: bytes | tuple[bytes, bytes] | None,
    header: bytes,
    sigs: list[bytes],
    info: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Vérifie les deux signatures (Ed25519 puis ML-DSA) sur l'en-tête de 46 octets.

    info (facultatif) reçoit les valeurs comparées pour la trace ; il n'influence pas le résultat.
    """
    ml_scheme = HYBRID_ML_SCHEMES[alg]
    if info is not None:
        info["signatures attendues"] = (
            f"2 : {SCHEME_ED25519.name} ({SCHEME_ED25519.sig_size} octets) "
            f"puis {ml_scheme.name} ({ml_scheme.sig_size} octets)"
        )
        info["signatures reçues"] = _sig_sizes(sigs)
        if isinstance(pk, (tuple, list)) and len(pk) == 2:
            info["clé publique Ed25519"] = abbrev(pk[0])
            info[f"clé publique {ml_scheme.name}"] = abbrev(pk[1])
        else:
            info["clés publiques"] = abbrev(pk)
    if pk is None:
        return (
            False,
            "Clés publiques hybrides introuvables (ed.pub et ml.pub attendus).",
        )
    if not isinstance(pk, (tuple, list)) or len(pk) != 2:
        return (
            False,
            "Clés publiques hybrides attendues sous la forme (pk_ed, pk_ml).",
        )
    pk_ed, pk_ml = pk[0], pk[1]
    if not isinstance(pk_ed, (bytes, bytearray)) or len(pk_ed) != SCHEME_ED25519.pk_size:
        return (
            False,
            f"Taille de clé publique Ed25519 invalide (attendu : {SCHEME_ED25519.pk_size}).",
        )
    if not isinstance(pk_ml, (bytes, bytearray)) or len(pk_ml) != ml_scheme.pk_size:
        return (
            False,
            f"Taille de clé publique {ml_scheme.name} invalide (attendu : {ml_scheme.pk_size}).",
        )
    if len(sigs) != 2:
        return (
            False,
            f"Nombre de signatures invalide en mode hybride : {len(sigs)} (attendu : 2).",
        )
    if len(sigs[0]) != SCHEME_ED25519.sig_size:
        return (
            False,
            f"Taille de la 1re signature invalide : {len(sigs[0])} (attendu : {SCHEME_ED25519.sig_size} pour Ed25519).",
        )
    if len(sigs[1]) != ml_scheme.sig_size:
        return (
            False,
            f"Taille de la 2e signature invalide : {len(sigs[1])} (attendu : {ml_scheme.sig_size} pour {ml_scheme.name}).",
        )

    def _report(name: str, valid: bool, seconds: float) -> None:
        """Note le résultat réel d'une signature, calculé par verify_hybrid."""
        if info is not None:
            info[f"signature {name}"] = (
                f"{'valide' if valid else 'INVALIDE'} en {duration_ms(seconds)}"
            )

    if info is not None:
        info["évaluation"] = "les deux vérifications sont calculées, sans court-circuit"
    if not verify_hybrid(bytes(pk_ed), bytes(pk_ml), header, sigs, ml_scheme, _report):
        return (
            False,
            f"Double signature hybride Ed25519 + {ml_scheme.name} invalide sur l'en-tête.",
        )
    return True, ""


def _sig_sizes(sigs: list[bytes]) -> str:
    """Nombre et tailles des signatures reçues, pour la trace."""
    sizes = " + ".join(f"{len(sig)}" for sig in sigs) or "aucune"
    return f"{len(sigs)} ({sizes} octets)"


def _state_snapshot(
    state_path: str | os.PathLike[str],
    slot_path: str | os.PathLike[str],
) -> dict[str, str]:
    """Lit l'état et le slot pour l'affichage seulement (jamais utilisé pour décider)."""
    try:
        state = load_state(state_path)
        version, min_epoch = str(state.version), str(state.min_epoch)
    except ValueError as exc:
        version = min_epoch = f"illisible ({exc})"
    slot = Path(slot_path)
    slot_text = preview(slot.read_bytes()) if slot.is_file() else "vide (aucun firmware installé)"
    return {"compteur de version": version, "min_epoch": min_epoch, "slot": slot_text}


def _refuse(
    trace: TraceFn | None,
    number: int,
    name: str,
    details: dict[str, str],
    code: str,
    message: str,
    state_path: str | os.PathLike[str],
    slot_path: str | os.PathLike[str],
) -> tuple[bool, str, str]:
    """Signale l'échec d'un contrôle à la trace (si fournie) et retourne le refus."""
    if trace is not None:
        trace(number, name, ECHEC, {**details, "code": code, "raison": message, "suite": NOT_EXECUTED})
        trace(8, "État de l'objet après", INFO, _state_snapshot(state_path, slot_path))
    return False, code, message


POLICY_RULES: dict[str, str] = {
    "hybrid": "la politique 'hybrid' n'accepte que les algorithmes hybrides",
    "any": "la politique 'any' n'accepte que les signatures simples",
}


def boot(
    blob: bytes,
    pk: bytes | tuple[bytes, bytes] | None,
    state_path: str | os.PathLike[str],
    slot_path: str | os.PathLike[str],
    policy: str = "hybrid",
    root_pk: tuple[bytes, bytes] | None = None,
    trace: TraceFn | None = None,
) -> tuple[bool, str, str]:
    """Vérifie une image signée et l'installe si toutes les vérifications réussissent.

    Avec root_pk (pk_ed, pk_ml de la racine), un certificat fmt=2 est exigé et les
    signatures de l'image sont vérifiées avec les clés du certificat, pas avec pk.
    trace (facultatif) est appelée à chaque étape avec (numéro, nom, résultat, détails) ;
    elle ne change ni l'ordre des contrôles, ni les décisions, ni les écritures.
    """
    if trace is not None:
        trace(0, "État de l'objet avant", INFO, _state_snapshot(state_path, slot_path))

    # (1) Analyse stricte du format binaire
    step = "Format de l'image"
    details: dict[str, str] = {
        "règle": "l'image doit suivre le format SBPQ : magic, fmt et alg connus, "
        "tailles annoncées cohérentes, aucun octet en trop",
        "taille reçue": (
            f"{len(blob)} octets" if isinstance(blob, (bytes, bytearray)) else type(blob).__name__
        ),
    }
    try:
        parsed = unpack_image(blob)
    except FormatError as exc:
        return _refuse(trace, 1, step, details, E_FORMAT, exc.message, state_path, slot_path)

    alg: int = parsed["alg"]
    fmt: int = parsed["fmt"]
    header: bytes = parsed["header"]
    payload: bytes = parsed["payload"]
    expected_sha256: bytes = parsed["sha256"]
    sigs: list[bytes] = parsed["sigs"]
    version: int = parsed["version"]

    if trace is not None:
        details["en-tête lu"] = (
            f"magic {header[:4]!r}, fmt {fmt}, alg {alg_label(alg)}, "
            f"version {version}, size {parsed['size']}"
        )
        details["sha256 annoncé"] = expected_sha256.hex()
        if parsed["cert"] is None:
            details["certificat"] = "absent (fmt=1)"
        details.update(layout_details(parsed["layout"]))
        trace(1, step, OK, details)

    # (2) Politique d'algorithme autorisé
    step = "Politique d'algorithme"
    allowed = HYBRID_ML_SCHEMES if policy == "hybrid" else SINGLE_SCHEMES
    details = {
        "règle": POLICY_RULES.get(policy, "politique inconnue : toute image est refusée"),
        "alg annoncé": alg_label(alg),
        "algorithmes autorisés": (
            ", ".join(alg_label(a) for a in allowed) if policy in POLICY_RULES else "aucun"
        ),
    }
    if policy == "hybrid":
        if alg not in HYBRID_ML_SCHEMES:
            return _refuse(
                trace, 2, step, details, E_ALG,
                f"Algorithme {alg} refusé par la politique 'hybrid' (attendu : 4 ou 5).",
                state_path, slot_path,
            )
    elif policy == "any":
        if alg not in SINGLE_SCHEMES:
            return _refuse(
                trace, 2, step, details, E_ALG,
                f"Algorithme {alg} non autorisé par la politique 'any' (attendu : 1, 2 ou 3).",
                state_path, slot_path,
            )
    else:
        return _refuse(
            trace, 2, step, details, E_ALG, f"Politique inconnue : {policy!r}.", state_path, slot_path
        )
    if trace is not None:
        trace(2, step, OK, details)

    # (3) Certificat : chaîne racine -> certificat -> clés de signature
    step = "Certificat"
    state: DeviceState | None = None
    if root_pk is None:
        details = {
            "règle": "sans clé racine configurée, une image avec certificat (fmt=2) est refusée",
            "clé racine": "aucune : clés de signature fournies directement",
            "fmt de l'image": str(fmt),
        }
        if fmt == FMT_WITH_CERT or parsed["cert"] is not None:
            return _refuse(
                trace, 3, step, details, E_CERT,
                "Image avec certificat (fmt=2) refusée : aucune clé publique racine configurée.",
                state_path, slot_path,
            )
        if trace is not None:
            trace(3, step, OK, details)
    else:
        details = {
            "règle": "la racine doit avoir signé le certificat (Ed25519 et ML-DSA), son alg doit "
            "être celui de l'en-tête et son epoch au moins égal à min_epoch",
            "fmt de l'image": str(fmt),
        }
        if fmt != FMT_WITH_CERT or parsed["cert"] is None:
            return _refuse(
                trace, 3, step, details, E_CERT,
                "Certificat requis (fmt=2) : image fmt=1 refusée.", state_path, slot_path,
            )
        if not isinstance(root_pk, (tuple, list)) or len(root_pk) != 2:
            return _refuse(
                trace, 3, step, details, E_CERT,
                "Clé publique racine attendue sous la forme (pk_ed, pk_ml).", state_path, slot_path,
            )
        if trace is not None:
            details["racine Ed25519"] = abbrev(root_pk[0])
            details["racine ML-DSA"] = abbrev(root_pk[1])
            details["certificat"] = f"{len(parsed['cert'])} octets"

        def _root_report(name: str, valid: bool, seconds: float) -> None:
            """Note le résultat réel d'une signature racine, calculé par verify_hybrid."""
            details[f"signature racine {name}"] = (
                f"{'valide' if valid else 'INVALIDE'} en {duration_ms(seconds)}"
            )

        t0 = perf_counter()
        try:
            cert_info = verify_certificate(
                parsed["cert"], root_pk[0], root_pk[1], _root_report if trace is not None else None
            )
        except RefusError as exc:
            details["durée"] = duration_ms(perf_counter() - t0)
            return _refuse(trace, 3, step, details, E_CERT, exc.message, state_path, slot_path)
        details["durée"] = duration_ms(perf_counter() - t0)
        details["alg du certificat / de l'en-tête"] = f"{cert_info['alg']} / {alg}"
        if cert_info["alg"] != alg:
            return _refuse(
                trace, 3, step, details, E_CERT,
                f"alg du certificat ({cert_info['alg']}) différent de l'alg de l'en-tête ({alg}).",
                state_path, slot_path,
            )
        state = load_state(state_path)
        details["epoch du certificat / min_epoch"] = f"{cert_info['epoch']} / {state.min_epoch}"
        if cert_info["epoch"] < state.min_epoch:
            return _refuse(
                trace, 3, step, details, E_REVOKED,
                f"Epoch du certificat ({cert_info['epoch']}) inférieur à min_epoch ({state.min_epoch}).",
                state_path, slot_path,
            )
        pk = (cert_info["pk_ed"], cert_info["pk_ml"])
        if trace is not None:
            details["clés de signature"] = f"celles du certificat (key_id {cert_info['key_id']})"
            trace(3, step, OK, details)

    # (4) Signature(s) sur l'en-tête de 46 octets
    step = "Signatures sur l'en-tête"
    details = {
        "règle": "chaque signature exigée doit être valide sur les 46 octets de l'en-tête",
        "message vérifié": f"les {len(header)} octets de l'en-tête (début {header[:8].hex(' ')})",
    }
    info = details if trace is not None else None
    t0 = perf_counter()
    if alg in HYBRID_ML_SCHEMES:
        sig_ok, sig_msg = _verify_hybrid_signatures(alg, pk, header, sigs, info)
    else:
        sig_ok, sig_msg = _verify_single_signature(alg, pk, header, sigs, info)
    details["durée"] = duration_ms(perf_counter() - t0)
    if not sig_ok:
        return _refuse(trace, 4, step, details, E_SIG, sig_msg, state_path, slot_path)
    if trace is not None:
        trace(4, step, OK, details)

    # (5) Vérification de l'empreinte SHA-256 du contenu
    step = "Empreinte SHA-256 du contenu"
    actual_sha256 = hashlib.sha256(payload).digest()
    details = {
        "règle": "le SHA-256 recalculé du contenu doit être égal au champ sha256 de l'en-tête",
        "contenu": preview(payload),
        "sha256 de l'en-tête": expected_sha256.hex(),
        "sha256 recalculé": actual_sha256.hex(),
    }
    if actual_sha256 != expected_sha256:
        return _refuse(
            trace, 5, step, details, E_HASH,
            "Le SHA-256 du contenu ne correspond pas au champ sha256 de l'en-tête.",
            state_path, slot_path,
        )
    if trace is not None:
        trace(5, step, OK, details)

    # (6) Compteur anti-retour monotone
    step = "Compteur anti-retour"
    if state is None:
        state = load_state(state_path)
    details = {
        "règle": "la version doit être strictement supérieure au compteur",
        "version de l'image": str(version),
        "compteur": str(state.version),
    }
    if version <= state.version:
        return _refuse(
            trace, 6, step, details, E_VERSION,
            f"Version {version} inférieure ou égale au compteur actuel ({state.version}).",
            state_path, slot_path,
        )
    if trace is not None:
        trace(6, step, OK, details)

    # (7) Installation atomique du contenu puis mise à jour du compteur
    _write_slot_atomic(Path(slot_path), payload)
    save_state(DeviceState(version=version, min_epoch=state.min_epoch), state_path)
    if trace is not None:
        trace(7, "Installation", OK, {
            "règle": "écriture atomique du slot, puis du compteur (fichier temporaire puis remplacement)",
            "slot écrit": preview(payload),
            "nouveau compteur": str(version),
        })
        trace(8, "État de l'objet après", INFO, _state_snapshot(state_path, slot_path))
    return True, "", f"v{version}"


def _read_or_empty(path: Path) -> bytes:
    """Lit un fichier de clé publique, ou retourne b"" s'il est absent."""
    return path.read_bytes() if path.is_file() else b""


def _cli_apply_revocation(
    revocation_path: Path,
    root_pk: tuple[bytes, bytes],
    state_path: Path,
) -> int:
    """Applique un message de révocation et affiche le résultat (code 0 ou 1)."""
    if not revocation_path.is_file():
        print(f"REFUS {E_CERT} : fichier de révocation introuvable ({revocation_path}).")
        return 1
    try:
        new_min_epoch = apply_revocation(
            revocation_path.read_bytes(), root_pk[0], root_pk[1], state_path
        )
    except RefusError as exc:
        print(f"REFUS {exc.code} : {exc.message}")
        return 1
    except ValueError as exc:
        print(f"REFUS : état de l'objet illisible ({exc}).")
        return 1
    print(f"RÉVOCATION APPLIQUÉE min_epoch={new_min_epoch}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """Construit l'analyseur d'arguments CLI pour bootloader.py."""
    parser = argparse.ArgumentParser(
        prog="python -m secureboot_pq.bootloader",
        description="Chargeur SecureBoot-PQ côté objet.",
    )
    parser.add_argument("--image", type=Path, help="Chemin vers l'image signée.")
    parser.add_argument(
        "--pubkey",
        type=Path,
        help="Dossier contenant ed.pub/ml.pub (hybrid) ou signing.pub (any) ; obligatoire sans --root-pub.",
    )
    parser.add_argument(
        "--root-pub",
        type=Path,
        help="Dossier de la clé publique racine (ed.pub, ml.pub) : certificat fmt=2 exigé.",
    )
    parser.add_argument(
        "--apply-revocation",
        type=Path,
        help="Message de révocation à appliquer à l'état (avec --root-pub, sans --image).",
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
        default="hybrid",
        choices=("any", "hybrid"),
        help="Politique d'algorithme accepté (défaut : hybrid).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Affiche chaque contrôle : règle, valeurs comparées, résultat, durée.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI de secureboot_pq.bootloader."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    root_pk: tuple[bytes, bytes] | None = None
    if args.root_pub is not None:
        # Fichier absent : clé vide, refusée par verify_certificate (E_CERT) dans l'ordre de boot().
        root_pk = (
            _read_or_empty(args.root_pub / "ed.pub"),
            _read_or_empty(args.root_pub / "ml.pub"),
        )

    if args.apply_revocation is not None:
        if root_pk is None or args.image is not None:
            parser.error("--apply-revocation s'utilise avec --root-pub, sans --image.")
        return _cli_apply_revocation(args.apply_revocation, root_pk, args.state)

    if args.image is None:
        parser.error("--image est obligatoire (sauf avec --apply-revocation).")
    if args.pubkey is None and root_pk is None:
        parser.error("--pubkey est obligatoire sans --root-pub.")

    if not args.image.is_file():
        print(f"REFUS {E_FORMAT} : fichier image introuvable ({args.image}).")
        return 1

    pk: bytes | tuple[bytes, bytes] | None = None
    if root_pk is not None:
        pk = None  # les clés de signature viennent du certificat
    elif args.policy == "hybrid":
        ed_pub_path = args.pubkey / "ed.pub"
        ml_pub_path = args.pubkey / "ml.pub"
        if ed_pub_path.is_file() and ml_pub_path.is_file():
            pk = (ed_pub_path.read_bytes(), ml_pub_path.read_bytes())
    else:
        pk_path = args.pubkey / "signing.pub"
        if pk_path.is_file():
            pk = pk_path.read_bytes()

    blob = args.image.read_bytes()

    try:
        ok, code, message = boot(
            blob=blob,
            pk=pk,
            state_path=args.state,
            slot_path=args.slot,
            policy=args.policy,
            root_pk=root_pk,
            trace=console_trace() if args.verbose else None,
        )
    except ValueError as exc:
        print(f"REFUS : état de l'objet illisible ({exc}).")
        return 1

    if ok:
        print(f"ACCEPTÉ {message}")
        return 0
    print(f"REFUS {code} : {message}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
