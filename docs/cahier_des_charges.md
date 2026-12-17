# Cahier des charges SecureBoot-PQ (résumé et traçabilité)

Le document qui fait foi est `docs/Cahier des charges SecureBoot-PQ.pdf`. Ce fichier en donne un résumé et relie chaque exigence à sa preuve dans le dépôt (ENF-08 : chaque exigence EF a au moins un test ou un script).

## Objectifs

- O1 : format d'image binaire lisible sans ambiguïté (en-tête de 46 octets, contenu, certificat optionnel, signatures).
- O2 : signatures Ed25519, ML-DSA-44, ML-DSA-65 et double signature hybride, les deux exigées.
- O3 : compteur de version monotone anti-retour.
- O4 : attaque démontrée sur une version naïve qui ne signe pas l'en-tête, puis corrigée.
- O5 : clé racine hors ligne qui certifie des clés de signature révocables.
- O6 : coût en tailles et en temps, et verdict pour un microcontrôleur de 64 Ko de RAM et 256 Ko de flash.

## Exigences fonctionnelles et preuves

| ID | Exigence (résumé) | Preuve |
|---|---|---|
| EF-01 | En-tête (version, taille, SHA-256, alg), contenu, signatures | `test_image_format.py` : T01, `test_pack_header_size_and_magic` |
| EF-02 | Sérialisation déterministe | `test_image_format.py` : T01 |
| EF-03 | Image mal formée refusée avant toute crypto | `test_image_format.py` : T02 ; `test_tamper.py` : T07 (taille) |
| EF-04 | Génération de clés Ed25519, ML-DSA-44, ML-DSA-65 | `test_crypto_roundtrip.py` : T03 |
| EF-05 | Interface commune keygen, sign, verify | `test_crypto_roundtrip.py` : T03, T04 |
| EF-06 | Outil signer en ligne de commande | `test_bootloader_accept.py` : `test_cli_signer_and_bootloader_end_to_end` |
| EF-07 | ACCEPTÉ ou REFUS avec code, code de sortie 0 ou 1 | `test_bootloader_accept.py` : T05 et tests CLI |
| EF-08 | Compteur dans un fichier (mémoire non volatile simulée) | `test_rollback.py` : T09 à T11, tests d'état invalide |
| EF-09 | Refus de toute version inférieure ou égale | `test_rollback.py` : T09, T10 |
| EF-10 | Compteur mis à jour seulement après installation | `test_bootloader_accept.py` : T05 ; `test_rollback.py` : T11 ; `test_slot_write_failure_...` |
| EF-11 | Image hybride : Ed25519 et ML-DSA sur le même message | `test_hybrid_policy.py` : T13 |
| EF-12 | Les deux signatures exigées | `test_hybrid_policy.py` : T14 à T16, absence de court-circuit |
| EF-13 | alg signé, politique qui refuse plus faible que l'hybride | `test_hybrid_policy.py` : T17, T18 ; `attacks/downgrade_algorithm.py` |
| EF-14 | Version naïve conservée | `naive/` ; `test_rollback.py` : T12 |
| EF-15 | Script d'attaque sur la version naïve | `attacks/rollback_naive.py` ; T12 |
| EF-16 | Version corrigée : même attaque refusée avec E_SIG | `attacks/rollback_fixed.py` ; T12 |
| EF-17 | Clé racine générée à part, ne signe que certificats et révocations | `keys/root.py` ; `test_revocation.py` : `test_cli_root_certificate_sign_boot_and_revocation` |
| EF-18 | Certificat : key_id, epoch, alg, clés publiques, signé par la racine | `test_certificates.py` : T19, T20, tailles |
| EF-19 | Bootloader : clé racine seule, chaîne racine, certificat, image | `test_certificates.py` : `test_image_signatures_checked_with_certificate_keys`, `test_fmt1_image_refused_when_root_given` (voir limite EF-19 au journal) |
| EF-20 | Révocation signée par la racine, min_epoch | `test_revocation.py` : T21 à T23 |
| EF-21 | Scénario complet de fuite | `attacks/key_leak.py` ; `test_revocation.py` : T24 |
| EF-22 | Tailles par configuration | `bench/sizes.py` ; `test_budget.py` : `test_sizes_match_section_11` |
| EF-23 | Temps de vérification, médiane sur au moins 100 exécutions | `bench/timing.py --runs 100` |
| EF-24 | Tableau tient, ne tient pas, à confirmer | `bench/budget.py` ; `test_budget.py` |
| EF-25 | Démonstration enchaînée | `demo/run_demo.py` |
| EF-26 à 28 | Extensions (LMS, carte, parc) | non réalisées (optionnelles) |

## Exigences non fonctionnelles

| ID | État |
|---|---|
| ENF-01 | Python 3.10 ou plus ; versions figées dans `requirements.txt` ; `pip install -e .` dans un venv ; vérifié sur un clone neuf, tests en moins d'une minute |
| ENF-02 | Démonstrations : clés et firmwares générés à chaque exécution (dossiers temporaires ou `artifacts/`) |
| ENF-03 | `secrets/*` et `*.key` ignorés par Git ; historique sans secret (`git log --all -- secrets`) |
| ENF-04 | Aucune cryptographie réécrite : `cryptography`, `dilithium-py`, `hashlib` |
| ENF-05 | Aucun `assert` pour un contrôle de sécurité dans `src/`, `naive/`, `attacks/` |
| ENF-06 | Refus par défaut (politique inconnue, alg inconnu, octets en trop, certificat non hybride, niveau de racine différent) |
| ENF-07 | Compteur et min_epoch écrits de façon atomique (fichier temporaire puis `os.replace`) |
| ENF-08 | Traçabilité : tableau ci-dessus |
| ENF-09 | Couverture de `src/` : 99 % |
| ENF-10 | Annotations de type et docstrings sur les fonctions publiques |
| ENF-11 | Messages de refus : code, champ, valeur attendue ou reçue |
| ENF-12 | Non applicable (projet mené seul) : voir `journal_decisions.md` |
| ENF-13 | README d'environ une page |
| ENF-14 | Temps PC étiquetés indicatifs ; chiffres microcontrôleur issus de pqm4 et cités |
