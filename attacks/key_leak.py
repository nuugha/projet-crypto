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


def _new_signing_key() -> tuple[tuple[bytes, bytes], tuple[bytes, bytes]]:
    """Génère une clé de signature hybride Ed25519 + ML-DSA-44 : (pk, sk)."""
    pk_ed, sk_ed = ED25519.keygen()
    pk_ml, sk_ml = MLDSA44.keygen()
    return (pk_ed, pk_ml), (sk_ed, sk_ml)


def run() -> list[str]:
    """Déroule le scénario de la section 9 et retourne les huit lignes de résultat."""
    lines: list[str] = []
    root_pk, root_keys = generate_root(44)
    pk_a, sk_a = _new_signing_key()
    cert_a = issue_certificate(root_keys, 1, 1, HYB_ED_MLDSA44, *pk_a)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        obj = {
            n: (tmp / f"objet{n}_state.json", tmp / f"objet{n}_slot.bin") for n in (1, 2)
        }

        def present(n: int, img: bytes) -> str:
            """Présente une image à l'objet n et formate le résultat."""
            state_path, slot_path = obj[n]
            ok, code, _ = boot(img, None, state_path, slot_path, root_pk=root_pk)
            if ok:
                return f"ACCEPTÉ (version {load(state_path).version})"
            return f"REFUS {code}"

        v1, v2 = load(obj[1][0]).version, load(obj[2][0]).version
        lines.append(
            f"Objets 1 et 2 en version {v1 if v1 == v2 else '?'}, racine hors ligne, certificat A (epoch 1) émis"
        )

        img_v2 = sign_image(b"firmware v2 legitime", 2, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(f"Objet 1, firmware v2 signé par A : {present(1, img_v2)}")
        lines.append(f"Objet 2, firmware v2 signé par A : {present(2, img_v2)}")

        evil_v3 = sign_image(b"firmware MALVEILLANT v3", 3, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(
            f"La clé de signature A fuite. Firmware malveillant v3 signé par A, objet 1 : {present(1, evil_v3)}"
        )

        revocation = make_revocation(root_keys, 2)
        try:
            apply_revocation(revocation, root_pk[0], root_pk[1], obj[1][0])
            status = "OK"
        except RefusError as exc:
            status = f"REFUS {exc.code}"
        lines.append(f"La racine publie la révocation min_epoch = 2. Objet 1 l'applique : {status}")

        evil_v4 = sign_image(b"firmware MALVEILLANT v4", 4, HYB_ED_MLDSA44, sk_a, cert=cert_a)
        lines.append(f"Firmware malveillant v4 signé par A, objet 1 : {present(1, evil_v4)}")

        pk_b, sk_b = _new_signing_key()
        cert_b = issue_certificate(root_keys, 2, 2, HYB_ED_MLDSA44, *pk_b)
        good_v4 = sign_image(b"firmware v4 legitime", 4, HYB_ED_MLDSA44, sk_b, cert=cert_b)
        lines.append(
            "Certificat B (epoch 2) émis par la racine. Firmware v4 légitime signé par B, "
            f"objet 1 : {present(1, good_v4)}"
        )

        lines.append(
            "Limite : l'objet 2 n'a pas reçu la révocation. Firmware malveillant v4 signé par A, "
            f"objet 2 : {present(2, evil_v4)}"
        )
    return lines


def main() -> int:
    """Affiche le scénario ; code de sortie 0 seulement si les résultats sont ceux attendus."""
    lines = run()
    for line in lines:
        print(line)
    return 0 if lines == EXPECTED else 1


if __name__ == "__main__":
    raise SystemExit(main())
