# Format d'image SecureBoot-PQ

Tous les entiers sont big-endian (`struct` avec le préfixe `>`). Référence : section 6 du cahier des charges ; code : `src/secureboot_pq/image_format.py`.

## Image

```
en-tête (46) | contenu (size) | [fmt=2 : longueur (2) | certificat] | pour chaque signature : longueur (2) | signature
```

Rien après la dernière signature : tout octet en trop est un refus (E_FORMAT).

## En-tête (46 octets) : c'est le message signé

| Offset | Taille | Champ | Valeur |
|---|---|---|---|
| 0 | 4 | magic | `SBPQ` |
| 4 | 1 | fmt | 1 = sans certificat, 2 = avec certificat |
| 5 | 1 | alg | voir ci-dessous |
| 6 | 4 | version | entier non signé |
| 10 | 4 | size | taille du contenu, au plus 128 Ko |
| 14 | 32 | sha256 | SHA-256 du contenu |

La signature porte sur ces 46 octets. Comme ils contiennent le SHA-256 du contenu, elle lie contenu, version, taille et algorithme, et le bootloader peut hacher le contenu en flux. La version naïve (`naive/`) signe le contenu seul : c'est ce qui permet l'attaque M2.

## Algorithmes

| alg | Nom | Signatures, dans l'ordre | Tailles |
|---|---|---|---|
| 1 | ED25519 | Ed25519 | 64 |
| 2 | MLDSA44 | ML-DSA-44 | 2420 |
| 3 | MLDSA65 | ML-DSA-65 | 3309 |
| 4 | HYB_ED_MLDSA44 | Ed25519 puis ML-DSA-44 | 64, 2420 |
| 5 | HYB_ED_MLDSA65 | Ed25519 puis ML-DSA-65 | 64, 3309 |

## Certificat (fmt = 2)

| Champ | Taille |
|---|---|
| key_id | 4 |
| epoch | 4 |
| alg (4 ou 5 seulement) | 1 |
| pk_ed | 32 |
| pk_ml | 1312 (alg 4) ou 1952 (alg 5) |
| signatures racine | longueur (2) + Ed25519 (64), puis longueur (2) + ML-DSA (2420 ou 3309), sur les champs ci-dessus |

La racine est du même niveau ML-DSA que l'alg du certificat. Taille : 3841 octets (alg 4) ou 5370 octets (alg 5).

## Message de révocation

`REVOKE` (6 octets) + new_min_epoch (4 octets), suivi des deux signatures racine au même format que pour le certificat. Taille avec une racine de niveau 44 : 2498 octets.

## Ordre de vérification du bootloader

La première vérification qui échoue décide du refus ; un refus ne modifie ni le slot ni l'état.

1. Analyse stricte du format : E_FORMAT.
2. alg autorisé par la politique (`hybrid` : 4 ou 5 ; `any` : 1, 2 ou 3) : E_ALG.
3. Certificat :
   - sans racine configurée, une image fmt=2 est refusée : E_CERT ;
   - avec une racine configurée, une image fmt=1 est refusée : E_CERT ;
   - avec une racine, le certificat doit être signé par la racine et son alg égal à celui de l'en-tête : E_CERT ;
   - avec une racine, l'epoch du certificat doit être au moins égal à min_epoch : E_REVOKED.
4. Nombre et taille des signatures, validité sur l'en-tête (avec les clés du certificat en mode racine) : E_SIG.
5. SHA-256 du contenu : E_HASH.
6. Version strictement supérieure au compteur : E_VERSION.
7. Installation : slot puis compteur, chacun écrit de façon atomique.

## Tailles mesurées (`python bench/sizes.py`, contenu de 1000 octets)

| Configuration | Clé publique | Signature | Surcoût sans certificat | Surcoût avec certificat |
|---|---|---|---|---|
| ED25519 | 32 | 64 | 112 | aucun |
| MLDSA44 | 1312 | 2420 | 2468 | aucun |
| MLDSA65 | 1952 | 3309 | 3357 | aucun |
| HYB_ED_MLDSA44 | 1344 | 2484 | 2534 | 6377 |
| HYB_ED_MLDSA65 | 1984 | 3373 | 3423 | 8795 |
