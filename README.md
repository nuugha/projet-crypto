# SecureBoot-PQ

Chaîne de mise à jour de firmware signée, prête pour le post-quantique, simulée en Python : un outil de signature côté constructeur et un bootloader qui accepte ou refuse chaque image.
Le message signé est l'en-tête de 46 octets (version, taille, SHA-256 du contenu, algorithme), signé en Ed25519, ML-DSA-44/65 ou en double signature hybride, avec un compteur de version anti-retour.
Une clé racine hors ligne certifie des clés de signature révocables, et `bench/` chiffre le coût pour un microcontrôleur de 64 Ko de RAM et 256 Ko de flash.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell : .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
pytest -q
```

## Commandes

| But | Commande |
|---|---|
| Clés de signature | `python -m secureboot_pq.signer keygen --alg {ED25519,MLDSA44,MLDSA65,HYB_ED_MLDSA44,HYB_ED_MLDSA65} --out secrets` |
| Signer une image | `python -m secureboot_pq.signer sign --firmware <f> --version <n> --alg <alg> --key secrets/<alg> [--cert <cert>] --out <image>` |
| Clé racine | `python -m secureboot_pq.keys.root keygen --level {44,65} --out secrets` |
| Certificat | `python -m secureboot_pq.keys.certificate issue --root secrets/root44 --signing-key secrets/hyb_ed_mldsa44 --key-id <n> --epoch <n> --out <cert>` |
| Révocation | `python -m secureboot_pq.keys.revocation make --root secrets/root44 --new-min-epoch <n> --out <fichier>` |
| Bootloader | `python -m secureboot_pq.bootloader --image <image> (--pubkey secrets/<alg> \| --root-pub secrets/root44) [--policy {hybrid,any}] [--state ...] [--slot ...]` |
| Appliquer une révocation | `python -m secureboot_pq.bootloader --apply-revocation <fichier> --root-pub secrets/root44` |
| Tests, démo, budget | `pytest -q` ; `python demo/run_demo.py` ; `python bench/sizes.py` ; `python bench/timing.py --runs 100` ; `python bench/budget.py` |

La politique par défaut est `hybrid` : une image Ed25519, ML-DSA-44 ou ML-DSA-65 seule exige `--policy any`. Sous Windows PowerShell 5.1, ne créez pas de fichier avec `echo "..." > fichier` (UTF-16) : utilisez `python -c` ou `Out-File -Encoding ascii`.

## Exemple complet (PowerShell ou bash, depuis la racine)

```bash
python -c "import pathlib; [pathlib.Path('artifacts', f).unlink(missing_ok=True) for f in ('published.json', 'device_state.json', 'slot.bin')]"
python -m secureboot_pq.signer keygen --alg HYB_ED_MLDSA44 --out secrets
python -m secureboot_pq.keys.root keygen --level 44 --out secrets
python -m secureboot_pq.keys.certificate issue --root secrets/root44 --signing-key secrets/hyb_ed_mldsa44 --key-id 1 --epoch 1 --out artifacts/cert_A.bin
python -c "open('artifacts/fw_v2.bin', 'wb').write(b'firmware v2'); open('artifacts/fw_v3.bin', 'wb').write(b'firmware v3')"
python -m secureboot_pq.signer sign --firmware artifacts/fw_v2.bin --version 2 --alg HYB_ED_MLDSA44 --key secrets/hyb_ed_mldsa44 --cert artifacts/cert_A.bin --out artifacts/img_v2.bin
python -m secureboot_pq.bootloader --image artifacts/img_v2.bin --root-pub secrets/root44       # ACCEPTÉ v2
python -m secureboot_pq.bootloader --image artifacts/img_v2.bin --root-pub secrets/root44       # REFUS E_VERSION : ...
python -m secureboot_pq.keys.revocation make --root secrets/root44 --new-min-epoch 2 --out artifacts/rev2.bin
python -m secureboot_pq.bootloader --apply-revocation artifacts/rev2.bin --root-pub secrets/root44  # RÉVOCATION APPLIQUÉE min_epoch=2
python -m secureboot_pq.signer sign --firmware artifacts/fw_v3.bin --version 3 --alg HYB_ED_MLDSA44 --key secrets/hyb_ed_mldsa44 --cert artifacts/cert_A.bin --out artifacts/img_v3.bin
python -m secureboot_pq.bootloader --image artifacts/img_v3.bin --root-pub secrets/root44       # REFUS E_REVOKED : ...
```

## Codes de refus

Sortie du bootloader : `ACCEPTÉ v<n>` (code 0) ou `REFUS <code> : <explication>` (code 1), dans l'ordre de vérification ci-dessous. Un état de l'objet illisible donne `REFUS : état de l'objet illisible (...)` (code 1).

| Code | Sens |
|---|---|
| `E_FORMAT` | Image mal formée ou tronquée |
| `E_ALG` | Algorithme absent de la politique de l'objet |
| `E_CERT` | Certificat absent, invalide ou non signé par la racine |
| `E_REVOKED` | Epoch du certificat inférieur à `min_epoch` |
| `E_SIG` | Une signature exigée est absente ou fausse |
| `E_HASH` | Le contenu ne correspond pas au SHA-256 de l'en-tête |
| `E_VERSION` | Version inférieure ou égale au compteur |

## Limites

Python pur (dilithium-py), pas en temps constant ; les temps mesurés sur PC sont indicatifs. La révocation ne protège que les objets qui la reçoivent. Les autres limites sont dans `docs/journal_decisions.md`.

## Arborescence

```
src/secureboot_pq/   image_format, errors, device_state, signer, bootloader, crypto/ (ed25519, mldsa, hybrid), keys/ (root, certificate, revocation)
naive/               version volontairement vulnérable (signe le contenu seul)
attacks/             rollback_naive, rollback_fixed, downgrade_algorithm, key_leak
bench/               sizes, timing, budget, sources.csv (chiffres pqm4), results/
demo/run_demo.py     enchaîne les scénarios       tests/   pytest (T01 à T24 et plus)
docs/                cahier des charges, prompts, journal des décisions    report/   rapport
secrets/, artifacts/ générés, ignorés par Git      extensions/   lms, micropython, fleet (optionnel)
```
