# Journal des décisions SecureBoot-PQ

Une ligne par décision, datée. Les décisions qui changent une interface (format, codes de refus, signatures de fonctions) sont notées ici avant d'être codées.

## Décisions

- 2026-12-17 — `sign_hybrid(sk_ed, sk_ml, msg, ml_scheme)` et `verify_hybrid(pk_ed, pk_ml, msg, sigs, ml_scheme)` prennent le paramètre `ml_scheme` du prompt de l'étape 5, plus précis que la section 8 du cahier des charges (qui l'omet).
- 2026-12-17 — Fichier d'état illisible (JSON invalide, clé manquante, valeur négative) : la ligne de commande du bootloader affiche `REFUS : état de l'objet illisible (...)` avec le code de sortie 1, sans code E_* (la liste des codes est fixée par le cahier ; E_FORMAT est réservé à l'image). Un fichier image introuvable reste `REFUS E_FORMAT`.
- 2026-12-17 — Le signataire refuse une version strictement inférieure à la dernière publiée (`artifacts/published.json`) ; une version égale est acceptée, car le cahier dit seulement « inférieure ». Le bootloader refuse de toute façon une version inférieure ou égale au compteur.
- 2026-12-17 — Étape 6 : `boot()` reçoit un paramètre `root_pk: tuple[bytes, bytes] | None = None`. Sans racine, une image fmt=2 reste refusée avec E_CERT.
- 2026-12-17 — Étape 6 : `--pubkey` est facultatif quand `--root-pub` est donné (obligatoire sinon) ; `--apply-revocation <fichier>` s'utilise seul avec `--root-pub` et `--state`, sans `--image`.
- 2026-12-17 — Étape 6 : un certificat porte toujours `pk_ed` et `pk_ml` ; un certificat dont l'alg n'est pas hybride (1, 2 ou 3) est refusé avec E_CERT.
- 2026-12-17 — Étape 6 : `attacks/key_leak.py` suit le prompt (firmware malveillant v4 signé par A, refusé avec E_REVOKED après révocation) et non le cahier (section 9 : rejeu du firmware malveillant v3). `run()` retourne les 8 lignes affichées.

## Limites à reporter dans le rapport

- Ordre d'installation : le slot est écrit, puis le compteur. Un crash entre les deux laisse le nouveau firmware installé avec l'ancien compteur ; une image de version supérieure à l'ancien compteur (dont la même) peut alors être réinstallée. Le retour sous l'ancien compteur reste impossible.
- Écritures non atomiques : l'image signée (`out_path.write_bytes` dans signer.py), le slot du bootloader naïf et les fichiers de clés. Sont atomiques (fichier temporaire puis `os.replace`) : `slot.bin`, l'état de l'objet et `published.json`. Pas de verrou sur `published.json`.
- Python pur, pas en temps constant (dilithium-py est pédagogique) ; les temps mesurés sur PC sont indicatifs.
- La révocation ne protège que les objets qui la reçoivent : un objet jamais mis à jour reste exposé.
- Les tests « alg modifié » (T07 entre algorithmes simples, alg 4 → 5 en hybride) sont refusés par le contrôle de taille de signature ou de clé avant la vérification cryptographique, car les tailles diffèrent d'un algorithme à l'autre. Le refus E_SIG est correct, mais il ne prouve pas à lui seul que la signature couvre le champ alg (ce que prouvent T07 version et sha256).

## À faire à l'étape 8

- README : les commandes de l'étape 4 (algorithmes simples) exigent `--policy any`, car la politique par défaut est `hybrid` depuis l'étape 5.
- README : sous PowerShell 5.1, éviter `echo "..." > fichier` (écrit de l'UTF-16) ; utiliser `Out-File -Encoding ascii` ou `python -c "open(...).write(...)"`.
- Tests ciblés sur les refus de sécurité non couverts, sans toucher à src/ : bootloader.py lignes 83, 88, 100, 126, 132, 152, 202, 284-285, 308-310 ; device_state.py lignes 23 et 38-48.
- Proposer le contenu de `docs/cahier_des_charges.md`, `docs/format_image.md` et `docs/modele_de_menace.md`.
