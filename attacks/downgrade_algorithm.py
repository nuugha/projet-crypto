"""Démonstration M4 : refus de la rétrogradation d'algorithme vers une signature simple."""

from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.device_state import load
from secureboot_pq.image_format import (
    ED25519 as ALG_ED25519,
    HYB_ED_MLDSA44,
    pack_image,
    unpack_image,
)
from secureboot_pq.signer import sign_image


def main() -> int:
    """Exécute le scénario de défense contre la rétrogradation d'algorithme (M4)."""
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA44.keygen()
    pk_hyb = (pk_ed, pk_ml)
    sk_hyb = (sk_ed, sk_ml)

    fw_v2 = b"FIRMWARE HYBRIDE v2"
    fw_v3 = b"FIRMWARE v3"

    img_hyb_v2 = sign_image(fw_v2, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    img_ed_v3 = sign_image(fw_v3, version=3, alg=ALG_ED25519, sk=sk_ed)
    img_hyb_v3 = sign_image(fw_v3, version=3, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    parsed_hyb_v3 = unpack_image(img_hyb_v3)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        print(f"Objet exigeant l'hybride, en version {load(state_path).version}")

        ok_v2, code_v2, msg_v2 = boot(img_hyb_v2, pk_hyb, state_path, slot_path)
        if not ok_v2:
            print(f"Échec inattendu sur la v2 hybride : {code_v2} {msg_v2}")
            return 1
        print(f"Image hybride légitime v2 : ACCEPTÉ (version {load(state_path).version})")

        ok_ed, code_ed, _ = boot(img_ed_v3, pk_hyb, state_path, slot_path)
        if ok_ed:
            print("Échec inattendu : l'image Ed25519 seule a été acceptée.")
            return 1
        print(f"Image Ed25519 seule légitime v3 : REFUS {code_ed}")

        no_ml = pack_image(
            parsed_hyb_v3["header"],
            parsed_hyb_v3["payload"],
            [parsed_hyb_v3["sigs"][0]],
        )
        ok_no_ml, code_no_ml, _ = boot(no_ml, pk_hyb, state_path, slot_path)
        if ok_no_ml:
            print("Échec inattendu : l'image sans signature ML-DSA a été acceptée.")
            return 1
        print(f"Image hybride v3 sans la signature ML-DSA : REFUS {code_no_ml}")

        no_ed = pack_image(
            parsed_hyb_v3["header"],
            parsed_hyb_v3["payload"],
            [parsed_hyb_v3["sigs"][1]],
        )
        ok_no_ed, code_no_ed, _ = boot(no_ed, pk_hyb, state_path, slot_path)
        if ok_no_ed:
            print("Échec inattendu : l'image sans signature Ed25519 a été acceptée.")
            return 1
        print(f"Image hybride v3 sans la signature Ed25519 : REFUS {code_no_ed}")

        forged_alg = bytearray(img_hyb_v3)
        forged_alg[5] = ALG_ED25519
        ok_alg, code_alg, _ = boot(bytes(forged_alg), pk_hyb, state_path, slot_path)
        if ok_alg:
            print("Échec inattendu : l'image avec champ alg falsifié a été acceptée.")
            return 1
        print(f"Image hybride v3 déclarée Ed25519 (champ alg modifié) : REFUS {code_alg}")

        print("DÉFENSE RÉUSSIE : aucune rétrogradation n'a été acceptée.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
