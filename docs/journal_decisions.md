# Journal des décisions SecureBoot-PQ

Une ligne par décision, datée. Les décisions qui changent une interface (format, codes de refus, signatures de fonctions) sont notées ici avant d'être codées.

## Décisions

- 2026-12-17 — `sign_hybrid(sk_ed, sk_ml, msg, ml_scheme)` et `verify_hybrid(pk_ed, pk_ml, msg, sigs, ml_scheme)` prennent le paramètre `ml_scheme` de la spécification de l'étape 5, plus précis que la section 8 du cahier des charges (qui l'omet).
- 2026-12-17 — Fichier d'état illisible (JSON invalide, clé manquante, valeur négative) : la ligne de commande du bootloader affiche `REFUS : état de l'objet illisible (...)` avec le code de sortie 1, sans code E_* (la liste des codes est fixée par le cahier ; E_FORMAT est réservé à l'image). Un fichier image introuvable reste `REFUS E_FORMAT`.
- 2026-12-17 — Le signataire refuse une version strictement inférieure à la dernière publiée (`artifacts/published.json`) ; une version égale est acceptée, car le cahier dit seulement « inférieure ». Le bootloader refuse de toute façon une version inférieure ou égale au compteur.
- 2026-12-17 — Étape 6 : `boot()` reçoit un paramètre `root_pk: tuple[bytes, bytes] | None = None`. Sans racine, une image fmt=2 reste refusée avec E_CERT.
- 2026-12-17 — Étape 6 : `--pubkey` est facultatif quand `--root-pub` est donné (obligatoire sinon) ; `--apply-revocation <fichier>` s'utilise seul avec `--root-pub` et `--state`, sans `--image`.
- 2026-12-17 — Étape 6 : un certificat porte toujours `pk_ed` et `pk_ml` ; un certificat dont l'alg n'est pas hybride (1, 2 ou 3) est refusé avec E_CERT.
- 2026-12-17 — Étape 6 : `attacks/key_leak.py` suit la spécification de l'étape (firmware malveillant v4 signé par A, refusé avec E_REVOKED après révocation) et non le cahier (section 9 : rejeu du firmware malveillant v3). `run()` retourne les 8 lignes affichées.

- 2026-12-17 — Étape 6 : le niveau ML-DSA de la racine doit être celui de l'alg du certificat (racine 44 pour alg 4, racine 65 pour alg 5). `issue_certificate` lève ValueError sinon, et `verify_certificate` refuse avec E_CERT (refus par défaut d'un cas non prévu).
- 2026-12-17 — Étape 6 : les signatures racine (certificats et révocations) passent par deux fonctions de `keys/root.py` : `sign_with_root(root_keys, msg)` et `verify_root_signed(blob, body_len, root_pk_ed, root_pk_ml)`. Elles imposent une longueur totale exacte et les tailles 64 puis 2420 ou 3309. `RootKeys(sk_ed, sk_ml, ml_scheme)` porte les clés privées de la racine ; son niveau se déduit de la taille de `ml.pub`.
- 2026-12-17 — Étape 6 : avec `--root-pub`, si `ed.pub` ou `ml.pub` est absent, la clé lue vaut b"". Le refus E_CERT tombe alors à l'étape (3) de boot(), ce qui préserve l'ordre E_FORMAT, E_ALG, E_CERT. `--pubkey` est ignoré quand `--root-pub` est donné : les clés de signature viennent du certificat.
- 2026-12-17 — Étape 6 : les tests T19 à T24 créent leurs fixtures de session dans chaque fichier (une racine et une clé de signature par fichier de test, pas par session), pour ne pas modifier conftest.py, qui appartient à l'étape 4.

- 2026-12-17 — Étape 7 : bench/sizes.py mesure sur de vraies images de 1000 octets de contenu ; le surcoût avec certificat utilise une racine du même niveau (44 ou 65). bench/budget.py réutilise `sizes.measure_sizes()` (import `from sizes import ...`, valable quand on lance `python bench/budget.py`).
- 2026-12-17 — Étape 7 : critère flash appliqué au pied de la lettre de la spécification de l'étape : clé publique de la configuration + surcoût d'image (avec certificat pour l'hybride) <= 16 Ko (1/8 d'un emplacement de 128 Ko). Constantes en tête de budget.py.
- 2026-12-17 — Étape 7, sources RAM : les valeurs MLDSA44 (12644 octets) et MLDSA65 (15149 octets) de bench/sources.csv viennent de pqm4, implémentation m4f, opération de vérification, et comptent la pile + la clé publique + la signature. Source : benchmarks.md de la branche master de pqm4, consulté le 2026-12-17 (fichier susceptible d'évoluer). Le format de sources.csv ne change pas : cette précision est consignée ici.
- 2026-12-17 — Étape 7 : les lignes ED25519 et hybrides de sources.csv, ainsi que la colonne temps, restent vides (« à confirmer ») : pqm4 ne publie ni Ed25519 ni de combinaison hybride, et aucun seuil de temps n'est fixé.
- 2026-12-17 — Étape 8 : `load_root_pub` (keys/root.py) supprimé, car c'était du code mort ; le bootloader lit `ed.pub` et `ml.pub` lui-même.
- 2026-12-17 — Étape 8 : les deux PDF de référence sont rangés dans docs/ avec `git mv`.
- 2026-12-17 — Étape 7 : bench/sources.csv est lu strictement : en-tête exact exigé ; une valeur sans source_url, illisible ou négative est ignorée ; une configuration inconnue ou présente sur plusieurs lignes est écartée avec un avertissement ; dans ces cas la cellule vaut « à confirmer » et la source « aucune ». Le temps est affiché sans verdict (seuil non fixé).

## Limites à reporter dans le rapport

- Ordre d'installation : le slot est écrit, puis le compteur. Un crash entre les deux laisse le nouveau firmware installé avec l'ancien compteur ; une image de version supérieure à l'ancien compteur (dont la même) peut alors être réinstallée. Le retour sous l'ancien compteur reste impossible.
- Écritures non atomiques : l'image signée (`out_path.write_bytes` dans signer.py), le slot du bootloader naïf, les fichiers de clés (dont ceux de la racine), les certificats et les messages de révocation produits en ligne de commande. Sont atomiques (fichier temporaire puis `os.replace`) : `slot.bin`, l'état de l'objet et `published.json`. Pas de verrou sur `published.json`.
- Python pur, pas en temps constant (dilithium-py est pédagogique) ; les temps mesurés sur PC sont indicatifs.
- La révocation ne protège que les objets qui la reçoivent : un objet jamais mis à jour reste exposé.
- Les tests « alg modifié » (T07 entre algorithmes simples, alg 4 → 5 en hybride) sont refusés par le contrôle de taille de signature ou de clé avant la vérification cryptographique, car les tailles diffèrent d'un algorithme à l'autre. Le refus E_SIG est correct, mais il ne prouve pas à lui seul que la signature couvre le champ alg (ce que prouvent T07 version et sha256).

- Un octet modifié dans le champ alg d'un certificat (4 → 5) est refusé par le contrôle de niveau et de longueur avant la vérification des signatures racine ; les autres zones (key_id, epoch, pk_ed, pk_ml, signatures) prouvent que la signature racine couvre le corps.
- EF-19 : la chaîne de confiance racine → certificat → image ne s'applique que si l'objet est configuré avec une racine (`root_pk` / `--root-pub`). Sans racine, le bootloader accepte encore une image fmt=1 vérifiée avec `--pubkey` (mode des étapes 4 et 5) et refuse toute image fmt=2 avec E_CERT. Un objet configuré avec une racine refuse toute image fmt=1 (E_CERT) : l'attaquant ne peut pas le ramener au mode sans certificat.
- `key_id` est informatif : il est couvert par la signature racine (un octet modifié donne E_CERT) et retourné par `verify_certificate`, mais aucune décision du bootloader ne l'utilise. La révocation se fait par epoch, pas par clé : relever min_epoch révoque d'un coup toutes les clés d'epoch inférieur.
- Séparation certificat / révocation : la racine signe les deux avec la même clé, et seule la longueur exacte du corps imposée par `verify_root_signed` (1353 ou 1993 octets pour un certificat, 10 pour une révocation) empêche de faire passer l'un pour l'autre. Piste de durcissement : un préfixe de domaine signé (par exemple `b"SBPQ-CERT"` et `b"SBPQ-REVOKE"`) en tête de chaque corps.
- État illisible : `boot()` lève ValueError au lieu de retourner un refus, et ce dès l'étape (3) en mode racine, où l'état est lu pour min_epoch. Rien n'est installé ; la ligne de commande affiche `REFUS : état de l'objet illisible (...)` avec le code 1, mais un appelant Python (par exemple `key_leak.run()`) doit attraper l'exception lui-même.
- La clé privée racine est stockée en clair dans `secrets/root44/` : la simulation ne reproduit pas une racine réellement hors ligne (HSM, machine isolée).

- Temps PC : Ed25519 passe par `cryptography` (OpenSSL, code C) alors que ML-DSA est en Python pur ; le rapport ML-DSA / Ed25519 mesuré (environ 70 à 110 fois) exagère donc l'écart réel. Les valeurs absolues dépendent de la machine (premier relevé : 13,9 ms pour ML-DSA-44 et 21,3 ms pour ML-DSA-65, contre 4,5 et 7,3 ms dans le cahier).
- Résultat de mesure (étape 7) : l'ordre « hybride plus lent que son ML-DSA seul » n'est pas garanti d'une exécution à l'autre. La vérification Ed25519 ajoute environ 0,2 ms, moins que le bruit de mesure d'une vérification ML-DSA en Python pur (une dizaine à une vingtaine de ms, 95e centile jusqu'à 20 ms et plus). C'est un résultat, pas un défaut : face à ML-DSA, Ed25519 ne coûte presque rien en temps de vérification, et la double signature coûte à peu près le prix de ML-DSA seul.
- Budget RAM : le verdict compare la RAM de vérification relevée à 64 Ko sans compter le reste du bootloader (pile, tampon SHA-256 en flux) ; pour les hybrides, pqm4 ne publie pas de ligne combinée : la valeur à saisir dans sources.csv (somme ou maximum Ed25519 + ML-DSA) est un choix à justifier dans le rapport.

## Écarts assumés avec le cahier des charges

- Les deux PDF de référence étaient à la racine du dépôt, hors arborescence ; ils sont rangés dans docs/ à l'étape 8.
- `extensions/fleet/simulate_fleet.py`, prévu par l'arborescence (section 7), n'existe que si l'extension 9b est réalisée ; seuls les `.gitkeep` d'extensions/ sont présents.
- ENF-12 (une branche par membre, revue de code croisée avant chaque fusion) ne s'applique pas : le projet est mené par une seule personne, avec relecture par revues d'étape et contrôles du contrôle à la place de la revue croisée.
- Scénario de key_leak : firmware malveillant v4 au lieu du rejeu du v3 (décision ci-dessus).

## Étape 8 : points traités

- README : `--policy any` pour les algorithmes simples et mise en garde sur `echo > fichier` sous PowerShell 5.1 : faits.
- Tests ciblés sur les refus de sécurité non couverts (B1 à B9), sans toucher à src/ : faits ; couverture de src/ à 99 %. Les seules lignes non couvertes sont les quatre `raise SystemExit(main())` et deux branches inatteignables de signer.py (ligne 80 : alg déjà refusé par pack_header ; ligne 296 : argparse impose une sous-commande).
- `tests/test_budget.py` teste bench/ en ajoutant bench/ à sys.path, sans modifier src/ ni pyproject.toml.
- Contenu de `docs/cahier_des_charges.md`, `docs/format_image.md` et `docs/modele_de_menace.md` : proposé, validé avec corrections, écrit.
- 2026-12-18 — Exception à la règle sur l'étape 7, demandée : bench/sizes.py, timing.py et budget.py affichent désormais les fichiers écrits avec un chemin relatif au dépôt (`bench/results/...`), pour qu'aucun chemin absolu de la machine n'apparaisse dans `report/sortie_demo.txt`. Recherche du nom de la machine et du préfixe des dossiers utilisateurs Windows dans tous les fichiers du dépôt et dans l'historique Git : seule l'ancienne `report/sortie_demo.txt` en contenait, elle a été régénérée.
- 2026-12-18 — Mutations ajoutées à l'étape 8 : contrôle SHA-256 du contenu supprimé dans bootloader.py (T06 échoue, seul) ; contrôle du magic de l'étape 1 supprimé dans `unpack_image` (T02 magic échoue). Les deux restaurées, `git diff` vide.
- 2026-12-18 — `report/sortie_demo.txt` est généré par une commande Python (UTF-8, date et commande en première ligne), jamais à la main ; la commande figure dans le bilan d'étape 8.
- 2026-12-18 — signer.py lignes 80 et 296 : garde-fous de refus par défaut inatteignables aujourd'hui, gardés ; ligne 300 (`raise SystemExit(main())`) exécutée par `python -m`, non mesurée par la couverture.

## Étape 8 bis : mode verbeux

- 2026-12-18 — Décision : un paramètre facultatif `trace=None` sur `boot()` (bootloader.py) et `sign_image()` (signer.py). S'il est fourni, il est appelé à chaque étape avec (numéro, nom, résultat, détails). Le résultat vaut OK ou ÉCHEC ; il vaut INFO pour l'état de l'objet affiché avant (étape 0) et après (étape 8). `--verbose` sur les lignes de commande du bootloader, du signer, de `demo/run_demo.py` et des scripts de scénario ; `--pause` (désactivé par défaut, sans effet sans `--verbose`) attend la touche Entrée entre deux étapes.
- Règle de conception : seules des valeurs réellement calculées sont affichées. Elles viennent de signer.py, bootloader.py et des modules de crypto. Pour les résultats par signature, `verify_hybrid`, `sign_hybrid`, `verify_root_signed` et `verify_certificate` reçoivent un rappel facultatif `report`, appelé après le calcul et sans effet sur le résultat. Aucun contrôle n'est réécrit dans la démo et aucun chiffre n'y est écrit à la main : positions des champs relues dans `HEADER_STRUCT`, octets et tailles relus sur les images, surcoût décomposé bloc par bloc sur les vraies images de bench/sizes.py.
- La trace ne reçoit que des chaînes, jamais d'octets bruts : clés publiques et signatures abrégées (taille et 8 premiers octets en hexadécimal), SHA-256 en entier, aucune clé privée. Pour ML-DSA, les 32 premiers octets de la clé privée (rho) sont aussi le début de la clé publique ; le test de non-fuite les exclut pour cette raison.
- Découpage réel du format : `unpack_image` (image_format.py, étape 1 validée) relève, au moment où il découpe l'image, chaque bloc avec sa position et sa longueur : en-tête, contenu, longueur et corps du certificat, longueur et corps de chaque signature. Ce relevé est la nouvelle clé `layout` du dictionnaire retourné ; aucun contrôle n'est modifié. L'étape 1 du bootloader, l'assemblage côté signer et la décomposition du surcoût dans bench/sizes.py lisent tous ce même relevé : aucune position n'est recalculée ailleurs.
- Nouveaux fichiers : `src/secureboot_pq/trace.py` (abréviations, affichage console, pause, narration des scénarios), `tests/test_trace.py`, `report/sortie_demo_verbeuse.txt`. naive/ n'est pas instrumenté : le scénario 1 montre les octets réels des deux images et le verdict du bootloader naïf.
- Sans option, rien ne change. `report/sortie_demo.txt` est identique (testé) et n'est pas régénéré ; les 209 tests existants passent sans modification.
- Équivalence avec et sans trace : la variable `SBPQ_TRACE_EQUIVALENCE=1` (tests/conftest.py) fait exécuter chaque appel à `boot()` de la suite existante deux fois : sans trace sur une copie de l'état, puis avec trace. Décision, code, message, exception et fichiers écrits sont comparés. Un test lance la suite dans ce mode.
- Mutations, restaurées après chacune (`git add -A` avant, `git diff` vide après) :
  - (a) appel de trace de l'étape 4 supprimé : 2 tests échouent ;
  - (b) échec de signature ignoré quand trace est fournie : 4 tests échouent, plus les tests de la démo verbeuse, car la démo elle-même échoue ; les 209 tests existants, lancés sans ce mode, ne la voient pas ;
  - (c) contrôle supplémentaire, 8 octets de clé privée transmis à la trace : 3 tests échouent.
- Limites : la trace n'influence pas la sécurité ; elle explique, elle ne prouve pas (la preuve reste dans les tests). Les durées affichées sont indicatives (PC, ML-DSA en Python pur, Ed25519 en code C via cryptography) et ne sont pas des temps de microcontrôleur. Le mode verbeux relit l'état et le slot pour l'affichage seulement ; un état illisible y apparaît « illisible », puis `boot()` lève la même erreur que sans trace.
