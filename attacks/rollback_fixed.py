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
from secureboot_pq.image_format import unpack_image
from secureboot_pq.signer import sign_image
from secureboot_pq.trace import changed_offsets, field_offset, parse_demo_args


def main(argv: list[str] | None = None) -> int:
    """Exécute le scénario de défense contre M2 et M3 sur le bootloader corrigé."""
    narrator = parse_demo_args(argv, "Attaque M2 et M3 sur le bootloader corrigé.")
    pk, sk = SCHEME_ED25519.keygen()

    fw_v1 = b"FIRMWARE v1 : contient une faille"
    fw_v5 = b"FIRMWARE v5 : faille corrigee"

    narrator.section("Ce que fait l'attaquant")
    narrator.say("Le constructeur a signé la v1 ainsi (signature sur les 46 octets de l'en-tête) :")
    img_v1 = sign_image(fw_v1, version=1, alg=ALG_ED25519, sk=sk, trace=narrator.trace)
    img_v5 = sign_image(fw_v5, version=5, alg=ALG_ED25519, sk=sk)

    forged_v1 = bytearray(img_v1)
    forged_v1[6:10] = struct.pack(">I", 6)

    start, length = field_offset("version")
    end = start + length
    narrator.say("L'attaquant rejoue la v1 telle quelle, puis la rejoue avec le champ version réécrit :")
    narrator.say(
        f"  octets {start} à {end - 1} (champ version) : "
        f"{img_v1[start:end].hex(' ')}  ->  {forged_v1[start:end].hex(' ')}"
    )
    narrator.say(f"  octets modifiés dans l'image : position(s) {changed_offsets(img_v1, bytes(forged_v1))}")
    narrator.say(
        "  signature recopiée telle quelle : "
        f"{'oui' if unpack_image(img_v1)['sigs'] == unpack_image(bytes(forged_v1))['sigs'] else 'non'}"
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        narrator.section("Ce que voit le bootloader")
        initial_state = load(state_path)
        print(f"Objet en version {initial_state.version}")

        narrator.say("> Présentation 1 : v5 légitime")
        ok_v5, code_v5, msg_v5 = boot(
            img_v5, pk, state_path, slot_path, policy="any", trace=narrator.trace
        )
        if not ok_v5:
            print(f"Échec inattendu sur la v5 légitime : {code_v5} {msg_v5}")
            return 1
        print(f"Installation de la v5 légitime : ACCEPTÉ (version {load(state_path).version})")

        narrator.say("> Présentation 2 : rejeu de la v1 telle quelle")
        ok_replay, code_replay, msg_replay = boot(
            img_v1, pk, state_path, slot_path, policy="any", trace=narrator.trace
        )
        if ok_replay:
            print("Échec inattendu : le rejeu tel quel de la v1 a été accepté.")
            return 1
        print(f"Rejeu de la v1 telle quelle : REFUS {code_replay}")

        narrator.say("> Présentation 3 : v1 avec le champ version réécrit en 6")
        ok_forged, code_forged, msg_forged = boot(
            bytes(forged_v1), pk, state_path, slot_path, policy="any", trace=narrator.trace
        )
        if ok_forged:
            print("Échec inattendu : l'image v1 falsifiée a été acceptée.")
            return 1
        print(f"Rejeu de la v1 avec le champ version modifié en 6 : REFUS {code_forged}")

        narrator.section("Conclusion")
        installed = slot_path.read_bytes()
        print(
            f"DÉFENSE RÉUSSIE : le firmware v1 n'a pas été installé. Contenu du slot : {installed!r}"
        )
        narrator.say(
            f"Rejeu tel quel : {code_replay} ({msg_replay}) ; "
            f"version réécrite : {code_forged} ({msg_forged})"
        )
        narrator.say(
            f"Les 46 octets vérifiés contiennent {forged_v1[start:end].hex(' ')} alors que la "
            f"signature porte sur {img_v1[start:end].hex(' ')} : toute modification de l'en-tête "
            "casse la signature."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
