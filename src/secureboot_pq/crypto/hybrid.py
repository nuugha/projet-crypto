"""Politique de signature et vérification hybride Ed25519 + ML-DSA sans court-circuit."""

from time import perf_counter
from typing import Callable, Sequence

from secureboot_pq.crypto.ed25519_impl import ED25519
from secureboot_pq.crypto.interface import SignatureScheme

SignReport = Callable[[str, bytes, float], None]
VerifyReport = Callable[[str, bool, float], None]


def sign_hybrid(
    sk_ed: bytes,
    sk_ml: bytes,
    msg: bytes,
    ml_scheme: SignatureScheme,
    report: SignReport | None = None,
) -> list[bytes]:
    """Signe msg avec Ed25519 puis ml_scheme et retourne [sig_ed, sig_ml].

    report (facultatif) reçoit (nom de l'algorithme, signature, durée en s), jamais la clé privée.
    """
    t0 = perf_counter()
    sig_ed = ED25519.sign(sk_ed, msg)
    t1 = perf_counter()
    sig_ml = ml_scheme.sign(sk_ml, msg)
    t2 = perf_counter()
    if report is not None:
        report(ED25519.name, sig_ed, t1 - t0)
        report(ml_scheme.name, sig_ml, t2 - t1)
    return [sig_ed, sig_ml]


def verify_hybrid(
    pk_ed: bytes,
    pk_ml: bytes,
    msg: bytes,
    sigs: Sequence[bytes],
    ml_scheme: SignatureScheme,
    report: VerifyReport | None = None,
) -> bool:
    """Vérifie [sig_ed, sig_ml] sans court-circuit ; vrai seulement si les deux sont valides.

    report (facultatif) reçoit (nom de l'algorithme, résultat, durée en s) pour chaque signature,
    après que les deux vérifications ont été calculées ; il n'influence pas le résultat.
    """
    if not isinstance(sigs, (list, tuple)) or len(sigs) != 2:
        return False

    sig_ed, sig_ml = sigs[0], sigs[1]
    t0 = perf_counter()
    ok_ed = ED25519.verify(pk_ed, msg, sig_ed)
    t1 = perf_counter()
    ok_ml = ml_scheme.verify(pk_ml, msg, sig_ml)
    t2 = perf_counter()
    if report is not None:
        report(ED25519.name, ok_ed, t1 - t0)
        report(ml_scheme.name, ok_ml, t2 - t1)
    return ok_ed and ok_ml
