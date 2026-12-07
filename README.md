# SecureBoot-PQ

Chaîne de mise à jour de firmware signée, prête pour le post-quantique (Ed25519 + ML-DSA), simulée en Python.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell : .venv\Scripts\Activate.ps1
pip install -e .
pip install -r requirements.txt
pytest -q
```
