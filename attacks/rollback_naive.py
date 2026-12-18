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
from secureboot_pq.image_format import unpack_image
from secureboot_pq.trace import (
    Narrator,
    changed_offsets,
    field_offset,
    parse_demo_args,
    preview,
    state_line,
)


def _explain_forgery(narrator: Narrator, img_v1: bytes, forged_v1: bytes) -> None:
    """Montre, octets réels à l'appui, ce que change l'attaquant et ce qui reste signé."""
    start, length = field_offset("version")
    end = start + length
    original, forged = unpack_image(img_v1), unpack_image(forged_v1)
    positions = changed_offsets(img_v1, forged_v1)
    narrator.say("L'attaquant possède l'image v1 légitime (signée par le constructeur, vulnérable).")
    narrator.say("Il réécrit le champ version de l'en-tête, sans aucune clé :")
    narrator.say(
        f"  octets {start} à {end - 1} (champ version) : "
        f"{img_v1[start:end].hex(' ')}  ->  {forged_v1[start:end].hex(' ')}"
    )
    narrator.say(
        f"  octets modifiés dans l'image : position(s) {positions} "
        f"({len(positions)} sur {len(img_v1)})"
    )
    narrator.say("Pourquoi la signature du contenu seul reste valide :")
    narrator.say(f"  le signataire naïf a signé le contenu seul : {preview(original['payload'])}")
    narrator.say(
        "  contenu identique dans l'image falsifiée : "
        f"{'oui' if original['payload'] == forged['payload'] else 'non'}"
    )
    narrator.say(
        "  signature recopiée telle quelle : "
        f"{'oui' if original['sigs'] == forged['sigs'] else 'non'}"
    )
    narrator.say(
        "  champ sha256 inchangé (il ne couvre que le contenu) : "
        f"{'oui' if original['sha256'] == forged['sha256'] else 'non'}"
    )
    narrator.say("  aucune donnée signée ne couvre le champ version.")


def main(argv: list[str] | None = None) -> int:
    """Exécute le scénario complet d'attaque par modification du champ version (M2)."""
    narrator = parse_demo_args(argv, "Attaque M2 sur le système naïf.")
    pk, sk = ED25519.keygen()

    fw_v1 = b"FIRMWARE v1 : contient une faille"
    fw_v5 = b"FIRMWARE v5 : faille corrigee"

    img_v1 = sign_naive(fw_v1, version=1, sk=sk)
    img_v5 = sign_naive(fw_v5, version=5, sk=sk)

    forged_v1 = bytearray(img_v1)
    forged_v1[6:10] = struct.pack(">I", 6)

    narrator.section("Ce que fait l'attaquant")
    _explain_forgery(narrator, img_v1, bytes(forged_v1))

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_path = tmp_path / "device_state.json"
        slot_path = tmp_path / "slot.bin"

        narrator.section("Ce que voit le bootloader")
        narrator.say(
            "Le bootloader naïf (naive/, volontairement vulnérable et non instrumenté) vérifie : "
            "le SHA-256 du contenu, la signature Ed25519 sur le contenu, puis version > compteur."
        )

        initial_state = load(state_path)
        print(f"Objet en version {initial_state.version}")

        narrator.say(f"  état avant : {state_line(state_path, slot_path)}")
        ok_v5, motif_v5 = boot_naive(img_v5, pk, state_path, slot_path)
        if not ok_v5:
            print(f"Échec inattendu sur la v5 légitime : {motif_v5}")
            return 1
        print(f"Installation de la v5 légitime : ACCEPTÉ ({motif_v5})")
        narrator.say(f"  état après : {state_line(state_path, slot_path)}")

        ok_replay, motif_replay = boot_naive(img_v1, pk, state_path, slot_path)
        if ok_replay:
            print("Échec inattendu : le rejeu tel quel de la v1 a été accepté.")
            return 1
        print(f"Rejeu de la v1 telle quelle : REFUS ({motif_replay})")
        narrator.say(f"  état après : {state_line(state_path, slot_path)}")

        ok_forged, motif_forged = boot_naive(bytes(forged_v1), pk, state_path, slot_path)
        if not ok_forged:
            print(f"Échec inattendu de l'attaque : {motif_forged}")
            return 1
        print("Rejeu de la v1 avec le champ version modifié en 6 : ACCEPTÉ")
        narrator.say(f"  état après : {state_line(state_path, slot_path)}")

        narrator.section("Conclusion")
        installed = slot_path.read_bytes()
        print(
            "ATTAQUE RÉUSSIE : le firmware v1 (vulnérable) est installé alors que l'objet était en version 5."
        )
        print(f"Contenu installé : {installed!r}")
        narrator.say(
            "Cause : la signature ne couvre pas l'en-tête ; modifier la version ne casse rien de signé."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
