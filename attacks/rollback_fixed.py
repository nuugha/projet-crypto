"""Démonstration M2 et M3 : échec du rollback modifié (E_SIG) et du rejeu (E_VERSION) sur le bootloader corrigé."""

from pathlib import Path
import struct
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.device_state import load
from secureboot_pq.image_format import ED25519 as ALG_ED25519
from secureboot_pq.signer import sign_image


def main() -> int:
    """Exécute le scénario de défense contre M2 et M3 sur le bootloader corrigé."""
    pk, sk = SCHEME_ED25519.keygen()

    fw_v1 = b"FIRMWARE v1 : contient une faille"
    fw_v5 = b"FIRMWARE v5 : faille corrigee"

    img_v1 = sign_image(fw_v1, version=1, alg=ALG_ED25519, sk=sk)
    img_v5 = sign_image(fw_v5, version=5, alg=ALG_ED25519, sk=sk)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        initial_state = load(state_path)
        print(f"Objet en version {initial_state.version}")

        ok_v5, code_v5, msg_v5 = boot(img_v5, pk, state_path, slot_path, policy="any")
        if not ok_v5:
            print(f"Échec inattendu sur la v5 légitime : {code_v5} {msg_v5}")
            return 1
        print(f"Installation de la v5 légitime : ACCEPTÉ (version {load(state_path).version})")

        ok_replay, code_replay, msg_replay = boot(
            img_v1, pk, state_path, slot_path, policy="any"
        )
        if ok_replay:
            print("Échec inattendu : le rejeu tel quel de la v1 a été accepté.")
            return 1
        print(f"Rejeu de la v1 telle quelle : REFUS {code_replay}")

        forged_v1 = bytearray(img_v1)
        forged_v1[6:10] = struct.pack(">I", 6)

        ok_forged, code_forged, msg_forged = boot(
            bytes(forged_v1), pk, state_path, slot_path, policy="any"
        )
        if ok_forged:
            print("Échec inattendu : l'image v1 falsifiée a été acceptée.")
            return 1
        print(f"Rejeu de la v1 avec le champ version modifié en 6 : REFUS {code_forged}")

        installed = slot_path.read_bytes()
        print(
            f"DÉFENSE RÉUSSIE : le firmware v1 n'a pas été installé. Contenu du slot : {installed!r}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
