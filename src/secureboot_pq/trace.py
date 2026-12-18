"""Trace pédagogique des étapes du signataire et du bootloader : affichage seulement, aucune décision.

Une fonction trace reçoit (numéro, nom, résultat, détails) où détails est un dict[str, str].
Elle ne reçoit jamais d'octets bruts : clés publiques et signatures arrivent déjà abrégées.
"""

import argparse
import os
from pathlib import Path
import struct
from typing import Callable

from secureboot_pq.device_state import load as load_state
from secureboot_pq.image_format import (
    ED25519,
    HEADER_SIZE,
    HEADER_STRUCT,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    MLDSA44,
    MLDSA65,
)

TraceFn = Callable[[int, str, str, dict[str, str]], None]

OK = "OK"
ECHEC = "ÉCHEC"
INFO = "INFO"

NOT_EXECUTED = "les contrôles suivants ne sont pas exécutés ; l'état de l'objet n'est pas modifié"
PAUSE_PROMPT = "    (Entrée pour continuer) "

ALG_NAMES: dict[int, str] = {
    ED25519: "ED25519",
    MLDSA44: "MLDSA44",
    MLDSA65: "MLDSA65",
    HYB_ED_MLDSA44: "HYB_ED_MLDSA44",
    HYB_ED_MLDSA65: "HYB_ED_MLDSA65",
}

# Champs de l'en-tête dans l'ordre de HEADER_STRUCT (">4sBBII32s").
HEADER_FIELDS: tuple[tuple[str, str], ...] = (
    ("magic", "4s"),
    ("fmt", "B"),
    ("alg", "B"),
    ("version", "I"),
    ("size", "I"),
    ("sha256", "32s"),
)


def alg_label(alg: int) -> str:
    """Identifiant d'algorithme suivi de son nom, par exemple « 4 (HYB_ED_MLDSA44) »."""
    return f"{alg} ({ALG_NAMES.get(alg, 'inconnu')})"


def abbrev(data: object) -> str:
    """Taille et 8 premiers octets en hexadécimal (clés publiques, signatures)."""
    if not isinstance(data, (bytes, bytearray)):
        return f"absent ou invalide ({type(data).__name__})"
    if len(data) == 0:
        return "0 octet"
    return f"{len(data)} octets, début {bytes(data[:8]).hex(' ')}"


def preview(data: bytes, limit: int = 40) -> str:
    """Taille et début lisible d'un contenu firmware (pas de clé)."""
    if len(data) == 0:
        return "vide (0 octet)"
    suffix = " ..." if len(data) > limit else ""
    return f"{len(data)} octets : {bytes(data[:limit])!r}{suffix}"


def duration_ms(seconds: float) -> str:
    """Durée mesurée en millisecondes (indicative)."""
    return f"{seconds * 1000:.2f} ms"


def header_fields(header: bytes) -> list[tuple[int, int, str, str, str]]:
    """Découpe un en-tête de 46 octets : (début, longueur, champ, hexadécimal, valeur lue)."""
    values = HEADER_STRUCT.unpack(header)
    fields: list[tuple[int, int, str, str, str]] = []
    offset = 0
    for (name, code), value in zip(HEADER_FIELDS, values):
        length = struct.calcsize(">" + code)
        raw = header[offset : offset + length]
        if name == "magic":
            shown = repr(value)
        elif name == "sha256":
            shown = value.hex()
        elif name == "alg":
            shown = alg_label(value)
        else:
            shown = str(value)
        fields.append((offset, length, name, raw.hex(" "), shown))
        offset += length
    if offset != HEADER_SIZE:
        raise ValueError(f"Découpage de l'en-tête incohérent : {offset} octets (attendu : {HEADER_SIZE}).")
    return fields


def field_offset(name: str) -> tuple[int, int]:
    """Position (début, longueur) d'un champ de l'en-tête."""
    offset = 0
    for field, code in HEADER_FIELDS:
        length = struct.calcsize(">" + code)
        if field == name:
            return offset, length
        offset += length
    raise KeyError(name)


def layout_details(layout: list[tuple[str, int, int]]) -> dict[str, str]:
    """Positions des blocs telles que relevées par unpack_image pendant le découpage."""
    return {
        name: f"octets {start} à {start + length - 1} ({length} octets)"
        for name, start, length in layout
    }


def wait_enter(pause: bool, ask: Callable[[str], str] = input) -> None:
    """Attend la touche Entrée si pause est vrai ; ne bloque jamais sinon (ni sur une entrée fermée)."""
    if not pause:
        return
    try:
        ask(PAUSE_PROMPT)
    except EOFError:
        pass


def console_trace(
    pause: bool = False,
    out: Callable[[str], None] = print,
    ask: Callable[[str], str] = input,
    indent: str = "  ",
) -> TraceFn:
    """Retourne une fonction trace qui affiche chaque étape (et attend Entrée si pause)."""

    def _trace(number: int, name: str, result: str, details: dict[str, str]) -> None:
        out(f"{indent}[{number}] {name} : {result}")
        width = max((len(key) for key in details), default=0)
        for key, value in details.items():
            out(f"{indent}    {key.ljust(width)} : {value}")
        wait_enter(pause, ask)

    return _trace


class Narrator:
    """Affichage verbeux d'un scénario de démonstration ; n'affiche rien si verbose est faux."""

    def __init__(
        self,
        verbose: bool = False,
        pause: bool = False,
        out: Callable[[str], None] = print,
        ask: Callable[[str], str] = input,
    ) -> None:
        """Mémorise les options ; pause n'a d'effet qu'avec verbose."""
        self.verbose = verbose
        self.pause = verbose and pause
        self._out = out
        self._ask = ask
        self._sections = 0

    @property
    def trace(self) -> TraceFn | None:
        """Fonction trace à passer à boot() ou sign_image(), ou None hors mode verbeux."""
        if not self.verbose:
            return None
        return console_trace(pause=self.pause, out=self._out, ask=self._ask)

    def section(self, title: str) -> None:
        """Ouvre une partie du scénario (attend Entrée avant, sauf pour la première)."""
        if not self.verbose:
            return
        if self._sections:
            wait_enter(self.pause, self._ask)
        self._sections += 1
        self._out(f"--- {title} ---")

    def say(self, text: str) -> None:
        """Affiche une ligne d'explication en mode verbeux."""
        if self.verbose:
            self._out(text)


def parse_demo_args(argv: list[str] | None, description: str) -> Narrator:
    """Lit --verbose et --pause d'un script de démonstration (None : aucune option) et retourne le narrateur."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--verbose", action="store_true", help="Détaille chaque étape.")
    parser.add_argument(
        "--pause", action="store_true", help="Avec --verbose : attend Entrée entre deux étapes."
    )
    args = parser.parse_args([] if argv is None else argv)
    return Narrator(verbose=args.verbose, pause=args.pause)


def changed_offsets(original: bytes, modified: bytes) -> list[int]:
    """Positions des octets qui diffèrent entre deux images de même taille."""
    if len(original) != len(modified):
        raise ValueError("Images de tailles différentes.")
    return [i for i, (a, b) in enumerate(zip(original, modified)) if a != b]


def state_line(state_path: str | os.PathLike[str], slot_path: str | os.PathLike[str]) -> str:
    """Résumé lisible de l'état de l'objet et du slot (affichage seulement)."""
    state = load_state(state_path)
    slot = Path(slot_path)
    slot_text = preview(slot.read_bytes()) if slot.is_file() else "vide"
    return f"compteur {state.version}, min_epoch {state.min_epoch}, slot {slot_text}"
