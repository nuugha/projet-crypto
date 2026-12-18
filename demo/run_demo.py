"""Script de démonstration enchaînant tous les scénarios SecureBoot-PQ.

--verbose : chaque scénario détaille ce que fait l'attaquant, ce que voit le bootloader et la conclusion.
--pause (avec --verbose) : attend la touche Entrée entre deux étapes, pour la soutenance.
"""

import argparse
from pathlib import Path
import subprocess
import sys
from typing import Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent

SCENARIOS: tuple[tuple[str, str], ...] = (
    ("attacks/rollback_naive.py", "Attaque M2 sur le système naïf (signature du contenu seul)"),
    ("attacks/rollback_fixed.py", "Même attaque sur le bootloader corrigé (signature de l'en-tête)"),
    ("attacks/downgrade_algorithm.py", "Rétrogradation d'algorithme face à la politique hybride (M4)"),
    ("attacks/key_leak.py", "Fuite de clé, révocation par min_epoch et rotation (M7, M8)"),
    ("bench/sizes.py", "Tailles des clés, signatures et images (section 11)"),
)

PAUSE_PROMPT = "(Entrée pour passer au scénario suivant) "


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    """Lit --verbose et --pause (None : aucune option)."""
    parser = argparse.ArgumentParser(description="Démonstration SecureBoot-PQ.")
    parser.add_argument("--verbose", action="store_true", help="Détaille chaque scénario.")
    parser.add_argument(
        "--pause", action="store_true", help="Avec --verbose : attend Entrée entre deux étapes."
    )
    return parser.parse_args([] if argv is None else list(argv))


def main(argv: Sequence[str] | None = None, ask: Callable[[str], str] = input) -> int:
    """Exécute les cinq scénarios dans l'ordre ; code 0 seulement si tous réussissent."""
    args = _parse(argv)
    pause = args.verbose and args.pause
    options = (["--verbose"] if args.verbose else []) + (["--pause"] if pause else [])
    results: list[bool] = []
    for number, (script, title) in enumerate(SCENARIOS, start=1):
        if pause and number > 1:
            try:
                ask(PAUSE_PROMPT)
            except EOFError:
                pass
        print(f"=== SCÉNARIO {number} : {title} ===", flush=True)
        completed = subprocess.run(
            [sys.executable, str(REPO_ROOT / script), *options], cwd=REPO_ROOT
        )
        results.append(completed.returncode == 0)
        print(flush=True)

    for number, ok in enumerate(results, start=1):
        print(f"scénario {number} : {'OK' if ok else 'ÉCHEC'}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
