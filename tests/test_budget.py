"""Tests de bench/ : tailles mesurées (section 11) et lecture stricte de bench/sources.csv."""

from pathlib import Path
import sys

import pytest

BENCH_DIR = Path(__file__).resolve().parent.parent / "bench"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import budget  # noqa: E402
import sizes  # noqa: E402

# Valeurs de référence de la section 11 du cahier des charges (octets).
SECTION_11 = {
    "ED25519": (32, 64, 112, None),
    "MLDSA44": (1312, 2420, 2468, None),
    "MLDSA65": (1952, 3309, 3357, None),
    "HYB_ED_MLDSA44": (1344, 2484, 2534, 6377),
    "HYB_ED_MLDSA65": (1984, 3373, 3423, 8795),
}
HEADER = "configuration,ram_octets,temps_ms,source_url\n"


@pytest.fixture(scope="module")
def measured() -> list[dict]:
    """Mesure les tailles une seule fois pour le module."""
    return sizes.measure_sizes()


@pytest.fixture
def sources_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, measured: list[dict]):
    """Redirige SOURCES_PATH et RESULTS_DIR vers tmp_path, et réutilise les tailles mesurées."""
    path = tmp_path / "sources.csv"
    monkeypatch.setattr(budget, "SOURCES_PATH", path)
    monkeypatch.setattr(budget, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(budget, "measure_sizes", lambda: measured)
    return path


def _by_name(lines: list[dict]) -> dict[str, dict]:
    """Indexe les lignes de budget par configuration."""
    return {line["configuration"]: line for line in lines}


def test_sizes_match_section_11(measured: list[dict]) -> None:
    """sizes.measure_sizes reproduit exactement le tableau de la section 11."""
    got = {
        r["configuration"]: (
            r["cle_publique"],
            r["signature"],
            r["surcout_sans_certificat"],
            r["surcout_avec_certificat"],
        )
        for r in measured
    }
    assert got == SECTION_11


def test_flash_verdict_and_threshold(measured: list[dict]) -> None:
    """Flash : tient pour les cinq configurations ; ne tient pas au-delà du seuil."""
    for row in measured:
        verdict, why = budget.flash_verdict(row)
        assert verdict == budget.TIENT
        assert str(budget.FLASH_BUDGET_BYTES) in why
    big = dict(measured[0], cle_publique=budget.FLASH_BUDGET_BYTES)
    assert budget.flash_verdict(big)[0] == budget.NE_TIENT_PAS


def test_missing_sources_file_gives_a_confirmer(sources_file: Path) -> None:
    """sources.csv absent : RAM et temps à confirmer, source aucune, avertissement."""
    lines, warnings = budget.build_budget()
    for line in lines:
        assert (line["ram"], line["ram_source"]) == (budget.A_CONFIRMER, budget.AUCUNE)
        assert (line["temps"], line["temps_source"]) == (budget.A_CONFIRMER, budget.AUCUNE)
    assert any("absent" in w for w in warnings)


def test_header_only_gives_a_confirmer(sources_file: Path) -> None:
    """sources.csv avec seulement l'en-tête : tout à confirmer, sans avertissement."""
    sources_file.write_text(HEADER, encoding="utf-8")
    lines, warnings = budget.build_budget()
    assert all(line["ram"] == budget.A_CONFIRMER for line in lines)
    assert warnings == []


def test_sourced_values_give_verdicts(sources_file: Path) -> None:
    """Une RAM sourcée sous 64 Ko tient, au-dessus ne tient pas ; le temps est affiché sans verdict."""
    sources_file.write_text(
        HEADER
        + "MLDSA44,1000,5,http://exemple.test/a\n"
        + "MLDSA65,70000,,http://exemple.test/b\n",
        encoding="utf-8",
    )
    lines = _by_name(budget.build_budget()[0])
    assert lines["MLDSA44"]["ram"] == budget.TIENT
    assert lines["MLDSA44"]["ram_source"] == "http://exemple.test/a"
    assert lines["MLDSA44"]["temps"] == "5 ms"
    assert "seuil non fixé" in lines["MLDSA44"]["temps_justification"]
    assert lines["MLDSA65"]["ram"] == budget.NE_TIENT_PAS
    assert lines["MLDSA65"]["temps"] == budget.A_CONFIRMER
    assert lines["ED25519"]["ram"] == budget.A_CONFIRMER


@pytest.mark.parametrize(
    "row, note",
    [
        ("MLDSA44,1000,5,\n", "sans source"),
        ("MLDSA44,beaucoup,5,http://x\n", "illisible"),
        ("MLDSA44,-5,5,http://x\n", "négative"),
    ],
)
def test_unsourced_or_bad_values_are_ignored(sources_file: Path, row: str, note: str) -> None:
    """Valeur sans source, illisible ou négative : ignorée, cellule à confirmer, source aucune."""
    sources_file.write_text(HEADER + row, encoding="utf-8")
    line = _by_name(budget.build_budget()[0])["MLDSA44"]
    assert (line["ram"], line["ram_source"]) == (budget.A_CONFIRMER, budget.AUCUNE)
    assert note in line["ram_justification"]


def test_duplicate_and_unknown_rows_are_discarded(sources_file: Path) -> None:
    """Configuration en double ou inconnue : écartée avec un avertissement."""
    sources_file.write_text(
        HEADER + "MLDSA44,1,1,http://x\nMLDSA44,2,2,http://x\nINCONNUE,1,1,http://x\n",
        encoding="utf-8",
    )
    lines, warnings = budget.build_budget()
    assert _by_name(lines)["MLDSA44"]["ram"] == budget.A_CONFIRMER
    assert any("plusieurs lignes" in w for w in warnings)
    assert any("inconnue" in w for w in warnings)


def test_wrong_header_ignores_file(sources_file: Path) -> None:
    """En-tête différent de celui attendu : fichier ignoré avec un avertissement."""
    sources_file.write_text("config,ram,temps,url\nMLDSA44,1,1,http://x\n", encoding="utf-8")
    lines, warnings = budget.build_budget()
    assert _by_name(lines)["MLDSA44"]["ram"] == budget.A_CONFIRMER
    assert any("en-tête attendu" in w for w in warnings)


def test_outputs_written_with_ram_scope_line(sources_file: Path) -> None:
    """budget.md commence par le titre puis la ligne sur le périmètre RAM ; budget.csv a ses 9 colonnes."""
    sources_file.write_text(HEADER, encoding="utf-8")
    lines, warnings = budget.build_budget()
    budget.write_outputs(lines, warnings)
    md = (budget.RESULTS_DIR / "budget.md").read_text(encoding="utf-8").splitlines()
    assert md[0].startswith("# Budget microcontrôleur")
    assert md[2] == budget.RAM_SCOPE
    header = (budget.RESULTS_DIR / "budget.csv").read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",") == list(lines[0])
