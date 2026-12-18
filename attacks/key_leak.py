"""Scénario complet M7 et M8 : fuite d'une clé de signature, révocation par min_epoch et rotation."""

from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519, MLDSA44
from secureboot_pq.device_state import load
from secureboot_pq.errors import RefusError
from secureboot_pq.image_format import HYB_ED_MLDSA44
from secureboot_pq.keys.certificate import issue_certificate
from secureboot_pq.keys.revocation import apply_revocation, make_revocation
from secureboot_pq.keys.root import generate_root
from secureboot_pq.signer import sign_image
from secureboot_pq.trace import Narrator, abbrev, parse_demo_args, state_line

EXPECTED: list[str] = [
    "Objets 1 et 2 en version 0, racine hors ligne, certificat A (epoch 1) émis",
    "Objet 1, firmware v2 signé par A : ACCEPTÉ (version 2)",
    "Objet 2, firmware v2 signé par A : ACCEPTÉ (version 2)",
    "La clé de signature A fuite. Firmware malveillant v3 signé par A, objet 1 : ACCEPTÉ (version 3)",
    "La racine publie la révocation min_epoch = 2. Objet 1 l'applique : OK",
    "Firmware malveillant v4 signé par A, objet 1 : REFUS E_REVOKED",
    "Certificat B (epoch 2) émis par la racine. Firmware v4 légitime signé par B, objet 1 : ACCEPTÉ (version 4)",
    "Limite : l'objet 2 n'a pas reçu la révocation. Firmware malveillant v4 signé par A, objet 2 : ACCEPTÉ (version 4)",
]

EPOCH_A = 1
EPOCH_B = 2
NEW_MIN_EPOCH = 2


def _new_signing_key() -> tuple[tuple[bytes, bytes], tuple[bytes, bytes]]:
    """Génère une clé de signature hybride Ed25519 + ML-DSA-44 : (pk, sk)."""
    pk_ed, sk_ed = ED25519.keygen()
    pk_ml, sk_ml = MLDSA44.keygen()
    return (pk_ed, pk_ml), (sk_ed, sk_ml)


def run(narrator: Narrator | None = None) -> list[str]:
    """Déroule le scénario de la section 9 et retourne les huit lignes de résultat.

    narrator (facultatif) affiche le détail de chaque présentation ; les lignes retournées
    sont les mêmes avec ou sans lui.
    """
    say = narrator.say if narrator is not None else (lambda _text: None)
    trace = narrator.trace if narrator is not None else None
    lines: list[str] = []
    root_pk, root_keys = generate_root(44)
    pk_a, sk_a = _new_signing_key()
    cert_a = issue_certificate(root_keys, 1, EPOCH_A, HYB_ED_MLDSA44, *pk_a)

    if narrator is not None:
        narrator.section("Ce que fait l'attaquant")
    say(f"Racine hors ligne : Ed25519 {abbrev(root_pk[0])} ; ML-DSA {abbrev(root_pk[1])}")
    say(f"Certificat A : epoch {EPOCH_A}, {len(cert_a)} octets, signé par la racine")
    say("L'attaquant vole la clé de signature A et signe ses propres firmwares v3 puis v4 ;")
    say("ses images portent le certificat A, authentique : seule l'epoch permet de les écarter.")

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        obj = {
            n: (tmp / f"objet{n}_state.json", tmp / f"objet{n}_slot.bin") for n in (1, 2)
        }

        def both_states() -> None:
            """Affiche l'état des deux objets."""
            for n in (1, 2):
                say(f"  objet {n} : {state_line(*obj[n])}")

        def present(n: int, img: bytes, label: str) -> str:
            """Présente une image à l'objet n et formate le résultat."""
            state_path, slot_path = obj[n]
            say(f"> {label} -> objet {n}")
            ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk, trace=trace)
            result = f"ACCEPTÉ (version {load(state_path).version})" if ok else f"REFUS {code}"
            say(f"  résultat : {result}")
            both_states()
            return result

        if narrator is not None:
            narrator.section("Ce que voit le bootloader")
        both_states()
        v1, v2 = load(obj[1][0]).version, load(obj[2][0]).version
        lines.append(
            f"Objets 1 et 2 en version {v1 if v1 == v2 else '?'}, racine hors ligne, certificat A (epoch 1) émis"
        )

        img_v2 = sign_image(b"firmware v2 legitime", 2, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(f"Objet 1, firmware v2 signé par A : {present(1, img_v2, 'firmware v2 signé par A')}")
        lines.append(f"Objet 2, firmware v2 signé par A : {present(2, img_v2, 'firmware v2 signé par A')}")

        evil_v3 = sign_image(b"firmware MALVEILLANT v3", 3, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(
            "La clé de signature A fuite. Firmware malveillant v3 signé par A, objet 1 : "
            f"{present(1, evil_v3, 'firmware MALVEILLANT v3 signé par A (clé volée)')}"
        )

        revocation = make_revocation(root_keys, NEW_MIN_EPOCH)
        before = load(obj[1][0]).min_epoch
        try:
            apply_revocation(revocation, root_pk[0], root_pk[1], obj[1][0])
            status = "OK"
        except RefusError as exc:
            status = f"REFUS {exc.code}"
        say(
            f"> Révocation signée par la racine ({len(revocation)} octets, new_min_epoch "
            f"{NEW_MIN_EPOCH}) -> objet 1 : {status}, min_epoch {before} -> {load(obj[1][0]).min_epoch}"
        )
        both_states()
        lines.append(f"La racine publie la révocation min_epoch = 2. Objet 1 l'applique : {status}")

        evil_v4 = sign_image(b"firmware MALVEILLANT v4", 4, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(
            "Firmware malveillant v4 signé par A, objet 1 : "
            f"{present(1, evil_v4, 'firmware MALVEILLANT v4 signé par A')}"
        )

        pk_b, sk_b = _new_signing_key()
        cert_b = issue_certificate(root_keys, 2, EPOCH_B, HYB_ED_MLDSA44, *pk_b)
        say(f"Rotation : certificat B, epoch {EPOCH_B}, {len(cert_b)} octets, émis par la racine")
        good_v4 = sign_image(b"firmware v4 legitime", 4, HYB_ED_MLDSA44, sk_b, cert=cert_b)
        lines.append(
            "Certificat B (epoch 2) émis par la racine. Firmware v4 légitime signé par B, "
            f"objet 1 : {present(1, good_v4, 'firmware v4 légitime signé par B')}"
        )

        lines.append(
            "Limite : l'objet 2 n'a pas reçu la révocation. Firmware malveillant v4 signé par A, "
            f"objet 2 : {present(2, evil_v4, 'firmware MALVEILLANT v4 signé par A')}"
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    """Affiche le scénario ; code de sortie 0 seulement si les résultats sont ceux attendus."""
    narrator = parse_demo_args(argv, "Fuite de clé, révocation par min_epoch et rotation.")
    lines = run(narrator if narrator.verbose else None)
    narrator.section("Conclusion")
    for line in lines:
        print(line)
    narrator.say(
        "La révocation protège l'objet qui l'a reçue ; un objet qui ne l'a pas reçue reste exposé."
    )
    return 0 if lines == EXPECTED else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
