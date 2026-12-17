# Modèle de menace SecureBoot-PQ

Référence : sections 2 et 3 du cahier des charges.

## Hypothèses

- H1 : l'attaquant contrôle le canal de livraison et peut modifier n'importe quel octet d'une image.
- H2 : la clé publique racine est provisionnée à la fabrication et n'est pas modifiable.
- H3 : l'attaquant ne peut pas écrire dans la mémoire non volatile (compteur de version, min_epoch), simulée par `artifacts/device_state.json`.
- H4 : la clé privée racine n'a jamais été exposée ; les clés de signature peuvent fuir.

## Menaces, contre-mesures et preuves

| ID | Menace | Contre-mesure | Preuve | Code de refus |
|---|---|---|---|---|
| M1 | Contenu modifié | SHA-256 du contenu dans l'en-tête signé | `test_tamper.py` : T06 | E_HASH |
| M2 | Champ version modifié sur la version naïve | La signature couvre l'en-tête entier | `attacks/rollback_naive.py` (attaque réussie), `attacks/rollback_fixed.py`, T07, T12 | E_SIG |
| M3 | Rejeu d'une ancienne image correctement signée | Compteur monotone, refus si version inférieure ou égale | `test_rollback.py` : T09 à T11 | E_VERSION |
| M4 | Rétrogradation vers une seule signature | alg signé, politique hybride | `attacks/downgrade_algorithm.py`, T17, T18 | E_ALG ou E_SIG |
| M5 | Casse future d'Ed25519 (ordinateur quantique) | Signature ML-DSA exigée en plus | `test_hybrid_policy.py` : T14, T16 | E_SIG |
| M6 | Cryptanalyse future de ML-DSA | Signature Ed25519 exigée en plus | `test_hybrid_policy.py` : T15, T16 | E_SIG |
| M7 | Fuite d'une clé de signature | Racine hors ligne, certificats révocables | `attacks/key_leak.py`, T21, T24 | E_REVOKED |
| M8 | Rejeu d'un certificat ou d'une révocation ancienne | min_epoch monotone, new_min_epoch strictement supérieur | `test_revocation.py` : T21, T22 | E_REVOKED, E_CERT |
| M9 | Image tronquée ou mal formée | Analyse stricte, refus au premier doute | `test_image_format.py` : T02 | E_FORMAT |

## Contrôle des tests par mutation

Chaque contrôle ci-dessous a été désactivé volontairement dans le code, une mutation à la fois, puis restauré (`git diff` vide vérifié après chacune), pour vérifier que les tests correspondants échouent :

- Étape 1 : vérification du magic supprimée dans `unpack_image` : T02 (magic) échoue.
- Étape 4 : vérification de signature simple forcée à vrai : T07 (version, sha256), T08 et T12 échouent ; tout le bloc E_SIG forcé à vrai : T07 (y compris alg), T08, T12, T14 à T16 échouent ; test de version supprimé : T09 et T10 échouent.
- Étape 5 : `and` remplacé par `or` dans `verify_hybrid` : T16 et le test d'absence de court-circuit échouent (T14 et T15 restent couverts par le contrôle du nombre de signatures) ; court-circuit ajouté : le test d'absence de court-circuit échoue ; test de politique supprimé : T17 et T18 échouent.
- Étape 6 : test de min_epoch supprimé : T21 et T24 échouent ; certificat accepté sans vérifier les signatures racine : T19 et T20 échouent ; new_min_epoch plus petit accepté : T22 échoue.
- Étape 8 : contrôle SHA-256 du contenu supprimé : T06 échoue.

## Hors modèle

Accès physique à l'objet, injection de fautes, canaux auxiliaires (temps, consommation), vrai démarrage matériel, chiffrement et transport du firmware.

## Risques résiduels

- Un objet qui n'a pas reçu la révocation reste exposé à la clé fuitée (ligne 8 de `key_leak.py`).
- Entre la fuite et la révocation, l'attaquant peut installer un firmware malveillant (ligne 4 de `key_leak.py`).
- La chaîne de confiance ne s'applique que si l'objet est configuré avec une racine (EF-19).
- La clé privée racine est stockée en clair dans `secrets/` : la simulation ne reproduit pas une racine réellement hors ligne (HSM, machine isolée).
- Un crash entre l'écriture du slot et celle du compteur laisse le nouveau firmware installé avec l'ancien compteur ; le retour sous l'ancien compteur reste impossible.
- Python pur, pas en temps constant : les canaux auxiliaires ne sont pas traités.
- Les autres limites (écritures non atomiques, séparation certificat/révocation par la seule longueur) sont dans `journal_decisions.md`.
