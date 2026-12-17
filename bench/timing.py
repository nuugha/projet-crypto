"""Mesure indicative sur PC du temps de vérification (médiane et 95e centile).

On mesure verify seul, sur l'en-tête de 46 octets déjà en mémoire (aucune lecture de
fichier), avec time.perf_counter, après WARMUP exécutions de chauffe.
ML-DSA est en Python pur (dilithium-py) ; Ed25519 passe par cryptography (code C) :
le rapport ML-DSA / Ed25519 exagère donc l'écart entre les algorithmes.
"""

import argparse
import csv
import math
import os
from pathlib import Path
import statistics
import sys
import time
from typing import Callable, Sequence

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto.hybrid import verify_hybrid
from secureboot_pq.image_format import unpack_image
from secureboot_pq.signer import (
    ALG_ID_TO_SCHEME,
    ALG_NAME_TO_ID,
    HYB_ALG_ID_TO_ML_SCHEME,
    sign_image,
)

CONFIGS: tuple[str, ...] = (
    "ED25519",
    "MLDSA44",
    "MLDSA65",
    "HYB_ED_MLDSA44",
    "HYB_ED_MLDSA65",
)
WARMUP = 3
DEFAULT_RUNS = 100
PAYLOAD = b"firmware de mesure"
MENTION = (
    "PC, Python pur, indicatif pour ML-DSA (dilithium-py) ; Ed25519 passe par "
    "cryptography (code C, pas Python pur) : ne pas lire comme des temps de microcontrôleur"
)
REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def _repo_relative(path: Path) -> str:
    """Chemin relatif à la racine du dépôt (aucun chemin absolu de la machine dans les sorties)."""
    return Path(os.path.relpath(path, REPO_ROOT)).as_posix()


def _make_verifier(name: str) -> Callable[[], bool]:
    """Prépare clés, image et en-tête ; retourne une fonction qui ne fait que verify."""
    alg_id = ALG_NAME_TO_ID[name]
    if alg_id in HYB_ALG_ID_TO_ML_SCHEME:
        ml_scheme = HYB_ALG_ID_TO_ML_SCHEME[alg_id]
        pk_ed, sk_ed = SCHEME_ED25519.keygen()
        pk_ml, sk_ml = ml_scheme.keygen()
        parsed = unpack_image(sign_image(PAYLOAD, 1, alg_id, (sk_ed, sk_ml)))
        header, sigs = parsed["header"], parsed["sigs"]
        return lambda: verify_hybrid(pk_ed, pk_ml, header, sigs, ml_scheme)
    scheme = ALG_ID_TO_SCHEME[alg_id]
    pk, sk = scheme.keygen()
    parsed = unpack_image(sign_image(PAYLOAD, 1, alg_id, sk))
    header, sig = parsed["header"], parsed["sigs"][0]
    return lambda: scheme.verify(pk, header, sig)


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Centile par rang le plus proche sur une liste triée."""
    rank = max(1, math.ceil(pct / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


def measure(name: str, runs: int) -> dict[str, float]:
    """Mesure runs vérifications après chauffe ; retourne médiane et 95e centile en ms."""
    verify = _make_verifier(name)
    for _ in range(WARMUP):
        if not verify():
            raise RuntimeError(f"Vérification {name} fausse pendant la chauffe.")
    times_ms: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        ok = verify()
        elapsed = time.perf_counter() - start
        if not ok:
            raise RuntimeError(f"Vérification {name} fausse pendant la mesure.")
        times_ms.append(elapsed * 1000.0)
    times_ms.sort()
    return {"median_ms": statistics.median(times_ms), "p95_ms": _percentile(times_ms, 95)}


def main(argv: Sequence[str] | None = None) -> int:
    """Mesure toutes les configurations, affiche le tableau et écrit timing.csv."""
    parser = argparse.ArgumentParser(description="Temps de vérification (PC, indicatif).")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="Vérifications par configuration.")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs doit être au moins 1.")

    results = {name: measure(name, args.runs) for name in CONFIGS}
    ref = results["ED25519"]["median_ms"]

    print("Temps de vérification de l'en-tête")
    print(MENTION)
    print(f"{args.runs} vérifications par configuration après {WARMUP} de chauffe, time.perf_counter")
    header = ("Configuration", "Médiane (ms)", "95e centile (ms)", "Rapport / ED25519")
    print(f"{header[0]:<16}{header[1]:>14}{header[2]:>18}{header[3]:>20}")
    rows = []
    for name, r in results.items():
        ratio = r["median_ms"] / ref
        print(f"{name:<16}{r['median_ms']:>14.3f}{r['p95_ms']:>18.3f}{ratio:>20.1f}")
        rows.append(
            {
                "configuration": name,
                "runs": args.runs,
                "mediane_ms": f"{r['median_ms']:.4f}",
                "p95_ms": f"{r['p95_ms']:.4f}",
                "rapport_ed25519": f"{ratio:.2f}",
                "mention": MENTION,
            }
        )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "timing.csv"
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nÉcrit : {_repo_relative(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
