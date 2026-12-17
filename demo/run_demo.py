"""Script de démonstration enchaînant tous les scénarios SecureBoot-PQ."""

from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

SCENARIOS: tuple[tuple[str, str], ...] = (
    ("attacks/rollback_naive.py", "Attaque M2 sur le système naïf (signature du contenu seul)"),
    ("attacks/rollback_fixed.py", "Même attaque sur le bootloader corrigé (signature de l'en-tête)"),
    ("attacks/downgrade_algorithm.py", "Rétrogradation d'algorithme face à la politique hybride (M4)"),
    ("attacks/key_leak.py", "Fuite de clé, révocation par min_epoch et rotation (M7, M8)"),
    ("bench/sizes.py", "Tailles des clés, signatures et images (section 11)"),
)


def main() -> int:
    """Exécute les cinq scénarios dans l'ordre ; code 0 seulement si tous réussissent."""
    results: list[bool] = []
    for number, (script, title) in enumerate(SCENARIOS, start=1):
        print(f"=== SCÉNARIO {number} : {title} ===", flush=True)
        completed = subprocess.run([sys.executable, str(REPO_ROOT / script)], cwd=REPO_ROOT)
        results.append(completed.returncode == 0)
        print(flush=True)

    for number, ok in enumerate(results, start=1):
        print(f"scénario {number} : {'OK' if ok else 'ÉCHEC'}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
