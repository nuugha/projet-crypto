"""Démonstration de l'attaque M2 : modification du champ version acceptée sur le bootloader naïf."""

from pathlib import Path
import struct
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from naive.bootloader_naive import boot_naive
from naive.signer_naive import sign_naive
from secureboot_pq.crypto import ED25519
from secureboot_pq.device_state import load


def main() -> int:
    """Exécute le scénario complet d'attaque par modification du champ version (M2)."""
    pk, sk = ED25519.keygen()

    fw_v1 = b"FIRMWARE v1 : contient une faille"
    fw_v5 = b"FIRMWARE v5 : faille corrigee"

    img_v1 = sign_naive(fw_v1, version=1, sk=sk)
    img_v5 = sign_naive(fw_v5, version=5, sk=sk)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        initial_state = load(state_path)
        print(f"Objet en version {initial_state.version}")

        ok_v5, motif_v5 = boot_naive(img_v5, pk, state_path, slot_path)
        if not ok_v5:
            print(f"Échec inattendu sur la v5 légitime : {motif_v5}")
            return 1
        print(f"Installation de la v5 légitime : ACCEPTÉ ({motif_v5})")

        ok_replay, motif_replay = boot_naive(img_v1, pk, state_path, slot_path)
        if ok_replay:
            print("Échec inattendu : le rejeu tel quel de la v1 a été accepté.")
            return 1
        print(f"Rejeu de la v1 telle quelle : REFUS ({motif_replay})")

        forged_v1 = bytearray(img_v1)
        forged_v1[6:10] = struct.pack(">I", 6)

        ok_forged, motif_forged = boot_naive(bytes(forged_v1), pk, state_path, slot_path)
        if not ok_forged:
            print(f"Échec inattendu de l'attaque : {motif_forged}")
            return 1
        print("Rejeu de la v1 avec le champ version modifié en 6 : ACCEPTÉ")

        installed = slot_path.read_bytes()
        print(
            "ATTAQUE RÉUSSIE : le firmware v1 (vulnérable) est installé alors que l'objet était en version 5."
        )
        print(f"Contenu installé : {installed!r}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
