"""Tableau de verdict du budget (flash, RAM, temps) sur microcontrôleur 64 Ko RAM / 256 Ko flash.

Aucun chiffre de RAM ni de temps de microcontrôleur n'est écrit ici : ils viennent de
bench/sources.csv (colonnes configuration, ram_octets, temps_ms, source_url), rempli à la
main à partir de résultats publiés (pqm4). Sans ligne sourcée, la cellule vaut "à confirmer".
"""

import csv
from pathlib import Path
import sys
from typing import Any

from sizes import CONFIGS, measure_sizes, repo_relative

# Constantes de la cible (modifiables).
SLOT_SIZE_BYTES = 128 * 1024  # un emplacement de firmware sur 256 Ko de flash, deux emplacements
FLASH_BUDGET_BYTES = SLOT_SIZE_BYTES // 8  # 16 Ko : un huitième d'un emplacement
RAM_BYTES = 64 * 1024  # RAM totale de la cible

BENCH_DIR = Path(__file__).resolve().parent
SOURCES_PATH = BENCH_DIR / "sources.csv"
RESULTS_DIR = BENCH_DIR / "results"
SOURCES_COLUMNS = ("configuration", "ram_octets", "temps_ms", "source_url")

TIENT = "tient"
NE_TIENT_PAS = "ne tient pas"
A_CONFIRMER = "à confirmer"
AUCUNE = "aucune"
RAM_SCOPE = (
    "RAM : la valeur comptée est la pile de vérification pqm4 + la clé publique + la signature, "
    "sans le reste du bootloader ni le tampon SHA-256."
)


def load_sources(path: Path) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Lit sources.csv ; retourne les lignes par configuration et des avertissements."""
    warnings: list[str] = []
    if not path.is_file():
        return {}, [f"{path.name} absent : RAM et temps à confirmer."]
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or tuple(reader.fieldnames) != SOURCES_COLUMNS:
            return {}, [f"{path.name} : en-tête attendu {','.join(SOURCES_COLUMNS)} ; fichier ignoré."]
        rows: dict[str, dict[str, str]] = {}
        duplicates: set[str] = set()
        for row in reader:
            name = (row.get("configuration") or "").strip()
            if not name:
                continue
            if name not in CONFIGS:
                warnings.append(f"{path.name} : configuration inconnue '{name}' ignorée.")
                continue
            if name in rows:
                duplicates.add(name)
            rows[name] = {k: (row.get(k) or "").strip() for k in SOURCES_COLUMNS}
    for name in sorted(duplicates):
        warnings.append(f"{path.name} : plusieurs lignes pour {name} ; ambiguïté, ligne ignorée.")
        rows.pop(name, None)
    return rows, warnings


def _sourced_number(row: dict[str, str] | None, column: str) -> tuple[float | None, str, str]:
    """Retourne (valeur, source, note) ; une valeur sans source ou illisible est ignorée."""
    if row is None or not row.get(column):
        return None, AUCUNE, "aucune ligne sourcée"
    source = row.get("source_url", "")
    if not source:
        return None, AUCUNE, "valeur sans source ignorée"
    try:
        value = float(row[column].replace(",", "."))
    except ValueError:
        return None, AUCUNE, f"valeur illisible '{row[column]}' ignorée"
    if value < 0:
        return None, AUCUNE, "valeur négative ignorée"
    return value, source, ""


def flash_verdict(size_row: dict[str, Any]) -> tuple[str, str]:
    """Verdict flash : clé publique + surcoût d'image (avec certificat pour l'hybride)."""
    with_cert = size_row["surcout_avec_certificat"]
    overhead = with_cert if with_cert is not None else size_row["surcout_sans_certificat"]
    label = "surcoût avec certificat" if with_cert is not None else "surcoût sans certificat"
    total = size_row["cle_publique"] + overhead
    verdict = TIENT if total <= FLASH_BUDGET_BYTES else NE_TIENT_PAS
    justification = (
        f"{size_row['cle_publique']} (clé publique) + {overhead} ({label}) = {total} octets "
        f"{'<=' if verdict == TIENT else '>'} {FLASH_BUDGET_BYTES} (1/8 d'un emplacement de {SLOT_SIZE_BYTES})"
    )
    return verdict, justification


def build_budget() -> tuple[list[dict[str, str]], list[str]]:
    """Construit une ligne de verdict par configuration."""
    sizes = {row["configuration"]: row for row in measure_sizes()}
    sources, warnings = load_sources(SOURCES_PATH)
    lines: list[dict[str, str]] = []
    for name in CONFIGS:
        flash, flash_why = flash_verdict(sizes[name])

        ram, ram_src, ram_note = _sourced_number(sources.get(name), "ram_octets")
        if ram is None:
            ram_verdict, ram_why = A_CONFIRMER, ram_note
        else:
            ram_verdict = TIENT if ram <= RAM_BYTES else NE_TIENT_PAS
            ram_why = f"{ram:g} octets {'<=' if ram_verdict == TIENT else '>'} {RAM_BYTES} (64 Ko)"

        tps, tps_src, tps_note = _sourced_number(sources.get(name), "temps_ms")
        if tps is None:
            tps_cell, tps_why = A_CONFIRMER, tps_note
        else:
            tps_cell, tps_why = f"{tps:g} ms", "sans verdict : seuil non fixé"

        lines.append(
            {
                "configuration": name,
                "flash": flash,
                "flash_justification": flash_why,
                "ram": ram_verdict,
                "ram_justification": ram_why,
                "ram_source": ram_src,
                "temps": tps_cell,
                "temps_justification": tps_why,
                "temps_source": tps_src,
            }
        )
    return lines, warnings


def write_outputs(lines: list[dict[str, str]], warnings: list[str]) -> None:
    """Écrit budget.csv et budget.md dans bench/results/."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with (RESULTS_DIR / "budget.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(lines[0]))
        writer.writeheader()
        writer.writerows(lines)

    md = [
        "# Budget microcontrôleur (64 Ko de RAM, 256 Ko de flash)",
        "",
        RAM_SCOPE,
        "",
        f"Flash : « tient » si clé publique + surcoût d'image (avec certificat pour l'hybride) "
        f"<= {FLASH_BUDGET_BYTES} octets, soit 1/8 d'un emplacement de {SLOT_SIZE_BYTES} octets. "
        "Tailles mesurées par bench/sizes.py.",
        "",
        "RAM et temps : chiffres relevés à la main dans bench/sources.csv (résultats publiés de pqm4), "
        "jamais inventés. Sans ligne sourcée : « à confirmer », source « aucune ». "
        "Les temps PC de bench/timing.py ne servent pas ici.",
        "",
        "| Configuration | Flash | Justification flash | RAM | Justification RAM | Source RAM | Temps | Justification temps | Source temps |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for line in lines:
        md.append("| " + " | ".join(line.values()) + " |")
    if warnings:
        md += ["", "Avertissements :", ""] + [f"- {w}" for w in warnings]
    (RESULTS_DIR / "budget.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    """Produit et affiche le tableau de verdict."""
    lines, warnings = build_budget()
    write_outputs(lines, warnings)
    print("Budget microcontrôleur : 64 Ko de RAM, 256 Ko de flash")
    print(RAM_SCOPE)
    print(f"{'Configuration':<16}{'Flash':<14}{'RAM':<14}{'Temps'}")
    for line in lines:
        print(f"{line['configuration']:<16}{line['flash']:<14}{line['ram']:<14}{line['temps']}")
    print()
    for line in lines:
        print(f"{line['configuration']} - flash : {line['flash_justification']}")
    print()
    for line in lines:
        print(f"{line['configuration']} - RAM : {line['ram_justification']} ; source : {line['ram_source']}")
        print(f"{line['configuration']} - temps : {line['temps_justification']} ; source : {line['temps_source']}")
    for warning in warnings:
        print(f"Avertissement : {warning}")
    print(f"\nÉcrit : {repo_relative(RESULTS_DIR / 'budget.md')}")
    print(f"Écrit : {repo_relative(RESULTS_DIR / 'budget.csv')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
