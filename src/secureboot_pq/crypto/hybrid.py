"""Politique de signature et vérification hybride Ed25519 + ML-DSA sans court-circuit."""

from typing import Sequence

from secureboot_pq.crypto.ed25519_impl import ED25519
from secureboot_pq.crypto.interface import SignatureScheme


def sign_hybrid(
    sk_ed: bytes,
    sk_ml: bytes,
    msg: bytes,
    ml_scheme: SignatureScheme,
) -> list[bytes]:
    """Signe msg avec Ed25519 puis ml_scheme et retourne [sig_ed, sig_ml]."""
    sig_ed = ED25519.sign(sk_ed, msg)
    sig_ml = ml_scheme.sign(sk_ml, msg)
    return [sig_ed, sig_ml]


def verify_hybrid(
    pk_ed: bytes,
    pk_ml: bytes,
    msg: bytes,
    sigs: Sequence[bytes],
    ml_scheme: SignatureScheme,
) -> bool:
    """Vérifie [sig_ed, sig_ml] sans court-circuit ; vrai seulement si les deux sont valides."""
    if not isinstance(sigs, (list, tuple)) or len(sigs) != 2:
        return False

    sig_ed, sig_ml = sigs[0], sigs[1]
    ok_ed = ED25519.verify(pk_ed, msg, sig_ed)
    ok_ml = ml_scheme.verify(pk_ml, msg, sig_ml)
    return ok_ed and ok_ml
