# Budget microcontrôleur (64 Ko de RAM, 256 Ko de flash)

RAM : la valeur comptée est la pile de vérification pqm4 + la clé publique + la signature, sans le reste du bootloader ni le tampon SHA-256.

Flash : « tient » si clé publique + surcoût d'image (avec certificat pour l'hybride) <= 16384 octets, soit 1/8 d'un emplacement de 131072 octets. Tailles mesurées par bench/sizes.py.

RAM et temps : chiffres relevés à la main dans bench/sources.csv (résultats publiés de pqm4), jamais inventés. Sans ligne sourcée : « à confirmer », source « aucune ». Les temps PC de bench/timing.py ne servent pas ici.

| Configuration | Flash | Justification flash | RAM | Justification RAM | Source RAM | Temps | Justification temps | Source temps |
|---|---|---|---|---|---|---|---|---|
| ED25519 | tient | 32 (clé publique) + 112 (surcoût sans certificat) = 144 octets <= 16384 (1/8 d'un emplacement de 131072) | à confirmer | aucune ligne sourcée | aucune | à confirmer | aucune ligne sourcée | aucune |
| MLDSA44 | tient | 1312 (clé publique) + 2468 (surcoût sans certificat) = 3780 octets <= 16384 (1/8 d'un emplacement de 131072) | tient | 12644 octets <= 65536 (64 Ko) | https://github.com/mupq/pqm4/blob/master/benchmarks.md | à confirmer | aucune ligne sourcée | aucune |
| MLDSA65 | tient | 1952 (clé publique) + 3357 (surcoût sans certificat) = 5309 octets <= 16384 (1/8 d'un emplacement de 131072) | tient | 15149 octets <= 65536 (64 Ko) | https://github.com/mupq/pqm4/blob/master/benchmarks.md | à confirmer | aucune ligne sourcée | aucune |
| HYB_ED_MLDSA44 | tient | 1344 (clé publique) + 6377 (surcoût avec certificat) = 7721 octets <= 16384 (1/8 d'un emplacement de 131072) | à confirmer | aucune ligne sourcée | aucune | à confirmer | aucune ligne sourcée | aucune |
| HYB_ED_MLDSA65 | tient | 1984 (clé publique) + 8795 (surcoût avec certificat) = 10779 octets <= 16384 (1/8 d'un emplacement de 131072) | à confirmer | aucune ligne sourcée | aucune | à confirmer | aucune ligne sourcée | aucune |
