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
from secureboot_pq.trace import Narrator, alg_label, field_offset, parse_demo_args


def _describe(narrator: Narrator, label: str, image: bytes) -> None:
    """Décrit une image présentée : alg annoncé, nombre et tailles des signatures (lus sur l'image)."""
    parsed = unpack_image(image)
    sizes = " + ".join(str(len(sig)) for sig in parsed["sigs"])
    narrator.say(
        f"  {label} : alg annoncé {alg_label(parsed['alg'])}, "
        f"{len(parsed['sigs'])} signature(s) ({sizes} octets)"
    )


def main(argv: list[str] | None = None) -> int:
    """Exécute le scénario de défense contre la rétrogradation d'algorithme (M4)."""
    narrator = parse_demo_args(argv, "Rétrogradation d'algorithme face à la politique hybride.")
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA44.keygen()
    pk_hyb = (pk_ed, pk_ml)
    sk_hyb = (sk_ed, sk_ml)

    fw_v2 = b"FIRMWARE HYBRIDE v2"
    fw_v3 = b"FIRMWARE v3"

    narrator.section("Ce que fait l'attaquant")
    img_hyb_v2 = sign_image(fw_v2, version=2, alg=HYB_ED_MLDSA44, sk=sk_hyb)
    img_ed_v3 = sign_image(fw_v3, version=3, alg=ALG_ED25519, sk=sk_ed)
    narrator.say("Le constructeur signe la v3 en hybride (deux signatures sur l'en-tête) :")
    img_hyb_v3 = sign_image(fw_v3, version=3, alg=HYB_ED_MLDSA44, sk=sk_hyb, trace=narrator.trace)
    parsed_hyb_v3 = unpack_image(img_hyb_v3)

    no_ml = pack_image(
        parsed_hyb_v3["header"],
        parsed_hyb_v3["payload"],
        [parsed_hyb_v3["sigs"][0]],
    )
    no_ed = pack_image(
        parsed_hyb_v3["header"],
        parsed_hyb_v3["payload"],
        [parsed_hyb_v3["sigs"][1]],
    )
    forged_alg = bytearray(img_hyb_v3)
    forged_alg[5] = ALG_ED25519

    alg_at, _ = field_offset("alg")
    narrator.say("L'attaquant veut faire accepter une protection plus faible que l'hybride :")
    _describe(narrator, "image Ed25519 seule (vraie signature, ancien algorithme)", img_ed_v3)
    _describe(narrator, "image hybride privée de sa signature ML-DSA", no_ml)
    _describe(narrator, "image hybride privée de sa signature Ed25519", no_ed)
    _describe(narrator, "image hybride dont le champ alg est réécrit", bytes(forged_alg))
    narrator.say(
        f"  octet {alg_at} (champ alg) : {img_hyb_v3[alg_at]:02x}  ->  {forged_alg[alg_at]:02x}"
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        narrator.section("Ce que voit le bootloader")
        print(f"Objet exigeant l'hybride, en version {load(state_path).version}")

        narrator.say("> Présentation 1 : image hybride légitime v2")
        ok_v2, code_v2, msg_v2 = boot(img_hyb_v2, pk_hyb, state_path, slot_path, trace=narrator.trace)
        if not ok_v2:
            print(f"Échec inattendu sur la v2 hybride : {code_v2} {msg_v2}")
            return 1
        print(f"Image hybride légitime v2 : ACCEPTÉ (version {load(state_path).version})")

        narrator.say("> Présentation 2 : image Ed25519 seule v3")
        ok_ed, code_ed, _ = boot(img_ed_v3, pk_hyb, state_path, slot_path, trace=narrator.trace)
        if ok_ed:
            print("Échec inattendu : l'image Ed25519 seule a été acceptée.")
            return 1
        print(f"Image Ed25519 seule légitime v3 : REFUS {code_ed}")

        narrator.say("> Présentation 3 : image hybride v3 sans la signature ML-DSA")
        ok_no_ml, code_no_ml, _ = boot(no_ml, pk_hyb, state_path, slot_path, trace=narrator.trace)
        if ok_no_ml:
            print("Échec inattendu : l'image sans signature ML-DSA a été acceptée.")
            return 1
        print(f"Image hybride v3 sans la signature ML-DSA : REFUS {code_no_ml}")

        narrator.say("> Présentation 4 : image hybride v3 sans la signature Ed25519")
        ok_no_ed, code_no_ed, _ = boot(no_ed, pk_hyb, state_path, slot_path, trace=narrator.trace)
        if ok_no_ed:
            print("Échec inattendu : l'image sans signature Ed25519 a été acceptée.")
            return 1
        print(f"Image hybride v3 sans la signature Ed25519 : REFUS {code_no_ed}")

        narrator.say("> Présentation 5 : image hybride v3 déclarée Ed25519")
        ok_alg, code_alg, _ = boot(
            bytes(forged_alg), pk_hyb, state_path, slot_path, trace=narrator.trace
        )
        if ok_alg:
            print("Échec inattendu : l'image avec champ alg falsifié a été acceptée.")
            return 1
        print(f"Image hybride v3 déclarée Ed25519 (champ alg modifié) : REFUS {code_alg}")

        narrator.section("Conclusion")
        print("DÉFENSE RÉUSSIE : aucune rétrogradation n'a été acceptée.")
        narrator.say(
            "La politique est fixée dans l'objet, pas lue dans l'image. Codes obtenus : "
            f"Ed25519 seule {code_ed}, sans ML-DSA {code_no_ml}, sans Ed25519 {code_no_ed}, "
            f"alg réécrit {code_alg}."
        )
        narrator.say(f"État final : version {load(state_path).version} (seule la v2 est installée).")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
