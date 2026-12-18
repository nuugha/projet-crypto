"""Calcul des tailles de clés, signatures et images pour chaque configuration d'algorithme.

Toutes les tailles sont MESURÉES sur de vraies images construites avec signer.sign_image :
aucune taille n'est écrite en dur ici.
"""

import csv
import os
from pathlib import Path
import sys
from typing import Any

from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.trace import parse_demo_args
from secureboot_pq.image_format import unpack_image
from secureboot_pq.keys.certificate import issue_certificate
from secureboot_pq.keys.root import generate_root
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
PAYLOAD_SIZE = 1000  # octets de contenu des images de mesure
ROOT_LEVEL_FOR_HYBRID: dict[str, int] = {"HYB_ED_MLDSA44": 44, "HYB_ED_MLDSA65": 65}

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = Path(__file__).resolve().parent / "results"
CSV_COLUMNS = (
    "configuration",
    "cle_publique",
    "signature",
    "surcout_sans_certificat",
    "surcout_avec_certificat",
)

# Palette catégorielle validée (ordre fixe), une teinte par mesure.
SERIES_COLORS = ("#257de0", "#f47230", "#00b894", "#f2a600")
TEXT_PRIMARY = "#191919"
TEXT_SECONDARY = "#666666"
GRID_COLOR = "#e6e6e6"


def repo_relative(path: Path) -> str:
    """Chemin relatif à la racine du dépôt (aucun chemin absolu de la machine dans les sorties)."""
    return Path(os.path.relpath(path, REPO_ROOT)).as_posix()


def _keygen(alg_id: int) -> tuple[Any, Any, int]:
    """Génère les clés d'une configuration ; retourne (pk, sk, taille de clé publique)."""
    if alg_id in HYB_ALG_ID_TO_ML_SCHEME:
        pk_ed, sk_ed = SCHEME_ED25519.keygen()
        pk_ml, sk_ml = HYB_ALG_ID_TO_ML_SCHEME[alg_id].keygen()
        return (pk_ed, pk_ml), (sk_ed, sk_ml), len(pk_ed) + len(pk_ml)
    pk, sk = ALG_ID_TO_SCHEME[alg_id].keygen()
    return pk, sk, len(pk)


def overhead_parts(image: bytes) -> list[tuple[str, int]]:
    """Décompose le surcoût d'une image (tout sauf le contenu), relu sur l'image elle-même."""
    return [
        (name, length)
        for name, _, length in unpack_image(image)["layout"]
        if name != "contenu"
    ]


def measure_sizes(breakdown: list[tuple[str, bytes, int]] | None = None) -> list[dict[str, Any]]:
    """Construit une image par configuration et mesure ses tailles en octets.

    breakdown (facultatif) reçoit (libellé, image, taille du contenu) pour chaque image mesurée.
    """
    payload = bytes(range(256)) * (PAYLOAD_SIZE // 256) + bytes(PAYLOAD_SIZE % 256)
    rows: list[dict[str, Any]] = []
    for name in CONFIGS:
        alg_id = ALG_NAME_TO_ID[name]
        pk, sk, pk_size = _keygen(alg_id)
        image = sign_image(payload, 1, alg_id, sk)
        parsed = unpack_image(image)
        if breakdown is not None:
            breakdown.append((f"{name} sans certificat", image, len(payload)))
        row: dict[str, Any] = {
            "configuration": name,
            "cle_publique": pk_size,
            "signature": sum(len(sig) for sig in parsed["sigs"]),
            "surcout_sans_certificat": len(image) - len(payload),
            "surcout_avec_certificat": None,
        }
        if name in ROOT_LEVEL_FOR_HYBRID:
            _, root_keys = generate_root(ROOT_LEVEL_FOR_HYBRID[name])
            cert = issue_certificate(root_keys, 1, 1, alg_id, pk[0], pk[1])
            image_cert = sign_image(payload, 1, alg_id, sk, cert=cert)
            row["surcout_avec_certificat"] = len(image_cert) - len(payload)
            if breakdown is not None:
                breakdown.append((f"{name} avec certificat", image_cert, len(payload)))
        rows.append(row)
    return rows


def _cell(value: int | None) -> str:
    """Formate une taille, ou 'aucun' si sans objet."""
    return "aucun" if value is None else str(value)


def print_table(rows: list[dict[str, Any]]) -> None:
    """Affiche le tableau aligné des tailles (octets)."""
    headers = ("Configuration", "Clé publique", "Signature", "Surcoût sans cert.", "Surcoût avec cert.")
    lines = [
        (
            r["configuration"],
            str(r["cle_publique"]),
            str(r["signature"]),
            str(r["surcout_sans_certificat"]),
            _cell(r["surcout_avec_certificat"]),
        )
        for r in rows
    ]
    widths = [max(len(h), *(len(line[i]) for line in lines)) for i, h in enumerate(headers)]
    print(f"Tailles en octets (contenu de {PAYLOAD_SIZE} octets, mesurées sur de vraies images)")
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    for line in lines:
        print("  ".join(c.ljust(w) for c, w in zip(line, widths)))


def write_csv(rows: list[dict[str, Any]], path: Path) -> None:
    """Écrit le tableau dans un CSV (cellule vide si sans objet)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row[k] is None else row[k]) for k in CSV_COLUMNS})


def write_chart(rows: list[dict[str, Any]], path: Path) -> None:
    """Graphique à barres horizontales groupées : quatre mesures par configuration."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    measures = (
        ("cle_publique", "Clé publique"),
        ("signature", "Signature(s)"),
        ("surcout_sans_certificat", "Surcoût image sans certificat"),
        ("surcout_avec_certificat", "Surcoût image avec certificat"),
    )
    n_conf, n_meas = len(rows), len(measures)
    bar_h = 0.8 / n_meas
    fig, ax = plt.subplots(figsize=(10, 6.5), dpi=150)
    fig.patch.set_facecolor("#ffffff")
    max_value = max(
        r[key] for r in rows for key, _ in measures if r[key] is not None
    )

    for m_idx, (key, label) in enumerate(measures):
        ys, values = [], []
        for c_idx, row in enumerate(rows):
            if row[key] is None:
                continue
            ys.append(c_idx + (m_idx - (n_meas - 1) / 2) * bar_h)
            values.append(row[key])
        ax.barh(
            ys, values, height=bar_h * 0.86, color=SERIES_COLORS[m_idx],
            label=label, edgecolor="#ffffff", linewidth=1,
        )
        for y, v in zip(ys, values):
            ax.text(
                v + max_value * 0.008, y, f"{v}", va="center", ha="left",
                fontsize=7.5, color=TEXT_PRIMARY,
            )

    ax.set_yticks(range(n_conf))
    ax.set_yticklabels([r["configuration"] for r in rows], color=TEXT_PRIMARY, fontsize=9)
    ax.invert_yaxis()
    ax.set_xlim(0, max_value * 1.12)
    ax.set_xlabel("octets", color=TEXT_SECONDARY, fontsize=9)
    ax.tick_params(axis="x", colors=TEXT_SECONDARY, labelsize=8)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID_COLOR, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID_COLOR)
    ax.set_title(
        f"Tailles par configuration (image de {PAYLOAD_SIZE} octets de contenu)",
        loc="left", color=TEXT_PRIMARY, fontsize=11,
    )
    ax.legend(
        loc="upper left", bbox_to_anchor=(0, -0.1), ncol=4, frameon=False,
        fontsize=8, labelcolor=TEXT_PRIMARY,
    )
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)


def print_breakdown(breakdown: list[tuple[str, bytes, int]]) -> None:
    """Affiche le calcul du surcoût de chaque image : somme des blocs = taille - contenu."""
    for label, image, payload_len in breakdown:
        parts = overhead_parts(image)
        terms = " + ".join(str(length) for _, length in parts)
        names = " + ".join(name for name, _ in parts)
        total = sum(length for _, length in parts)
        print(f"  {label} : {terms} = {total}")
        print(f"      ({names})")
        print(f"      vérification : image de {len(image)} octets - contenu de {payload_len} = {len(image) - payload_len}")


def main(argv: list[str] | None = None) -> int:
    """Mesure, affiche et enregistre sizes.csv et sizes.png (--verbose : détail du surcoût)."""
    narrator = parse_demo_args(argv, "Tailles des clés, signatures et images.")
    breakdown: list[tuple[str, bytes, int]] | None = [] if narrator.verbose else None
    rows = measure_sizes(breakdown)
    narrator.section("Ce que fait l'attaquant")
    narrator.say("Aucun attaquant : ce scénario mesure ce que coûte la défense, sur de vraies images.")
    narrator.section("Ce que voit le bootloader")
    narrator.say(
        f"Octets reçus en plus du contenu ({PAYLOAD_SIZE} octets), bloc par bloc, relus sur chaque image :"
    )
    if breakdown is not None:
        print_breakdown(breakdown)
    narrator.section("Conclusion")
    print_table(rows)
    write_csv(rows, RESULTS_DIR / "sizes.csv")
    write_chart(rows, RESULTS_DIR / "sizes.png")
    print(f"\nÉcrit : {repo_relative(RESULTS_DIR / 'sizes.csv')}")
    print(f"Écrit : {repo_relative(RESULTS_DIR / 'sizes.png')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
