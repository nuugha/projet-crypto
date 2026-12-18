"""Tests de la trace (étape 8 bis) : mêmes décisions avec et sans trace, aucune clé privée, sorties verbeuses."""

import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

from secureboot_pq import bootloader, signer
from secureboot_pq.bootloader import boot
from secureboot_pq.crypto import ED25519 as SCHEME_ED25519
from secureboot_pq.crypto import MLDSA44 as SCHEME_MLDSA44
from secureboot_pq.crypto import MLDSA65 as SCHEME_MLDSA65
from secureboot_pq.device_state import DeviceState, save
from secureboot_pq.image_format import (
    ED25519,
    HYB_ED_MLDSA44,
    HYB_ED_MLDSA65,
    MLDSA44,
    pack_image,
    unpack_image,
)
from secureboot_pq.keys.certificate import issue_certificate
from secureboot_pq.keys.root import generate_root
from secureboot_pq.signer import sign_image
from secureboot_pq.trace import (
    NOT_EXECUTED,
    PAUSE_PROMPT,
    Narrator,
    console_trace,
    wait_enter,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
Event = tuple[int, str, str, dict[str, str]]


class Recorder:
    """Fonction trace qui enregistre les événements et vérifie leur forme."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def __call__(self, number: int, name: str, result: str, details: dict[str, str]) -> None:
        assert isinstance(number, int) and isinstance(name, str)
        assert result in ("OK", "ÉCHEC", "INFO")
        assert all(isinstance(k, str) and isinstance(v, str) for k, v in details.items())
        self.events.append((number, name, result, dict(details)))

    @property
    def numbers(self) -> list[int]:
        return [event[0] for event in self.events]

    def step(self, number: int) -> Event:
        return next(event for event in self.events if event[0] == number)

    def text(self) -> str:
        return "\n".join(
            f"{n} {name} {res} " + " ".join(f"{k}={v}" for k, v in det.items())
            for n, name, res, det in self.events
        )


@pytest.fixture(scope="module")
def hyb44() -> dict[str, Any]:
    """Clés hybrides Ed25519 + ML-DSA-44."""
    pk_ed, sk_ed = SCHEME_ED25519.keygen()
    pk_ml, sk_ml = SCHEME_MLDSA44.keygen()
    return {"pk": (pk_ed, pk_ml), "sk": (sk_ed, sk_ml)}


@pytest.fixture(scope="module")
def root_setup(hyb44: dict[str, Any]) -> dict[str, Any]:
    """Racine niveau 44 et certificat epoch 1 pour la clé hyb44."""
    root_pk, root_keys = generate_root(44)
    cert = issue_certificate(root_keys, 7, 1, HYB_ED_MLDSA44, *hyb44["pk"])
    return {"root_pk": root_pk, "root_keys": root_keys, "cert": cert}


def _flip(blob: bytes, index: int) -> bytes:
    data = bytearray(blob)
    data[index] ^= 0x01
    return bytes(data)


def _cases(hyb44: dict[str, Any], root_setup: dict[str, Any], single: dict) -> list[dict[str, Any]]:
    """Cas d'acceptation et de refus couvrant les sept contrôles."""
    pk_ed1, sk_ed1 = single[ED25519]
    fw = b"firmware de test 8 bis"
    good = sign_image(fw, 6, HYB_ED_MLDSA44, hyb44["sk"])
    parsed = unpack_image(good)
    with_cert = sign_image(fw, 6, HYB_ED_MLDSA44, hyb44["sk"], cert=root_setup["cert"])
    other_root_pk, _ = generate_root(44)
    hybrid = {"pk": hyb44["pk"]}
    rooted = {"pk": None, "root_pk": root_setup["root_pk"]}
    return [
        {"id": "accepte", "blob": good, **hybrid},
        {"id": "E_FORMAT tronquée", "blob": good[:-1], **hybrid},
        {"id": "E_FORMAT magic", "blob": b"XBPQ" + good[4:], **hybrid},
        {"id": "E_ALG ed25519 seule", "blob": sign_image(fw, 6, ED25519, sk_ed1), **hybrid},
        {"id": "E_ALG politique any", "blob": good, "pk": hyb44["pk"], "policy": "any"},
        {"id": "E_ALG politique inconnue", "blob": good, "pk": hyb44["pk"], "policy": "x"},
        {"id": "E_CERT sans racine", "blob": with_cert, **hybrid},
        {"id": "E_SIG version modifiée", "blob": _flip(good, 9), **hybrid},
        {"id": "E_SIG signature ed modifiée", "blob": _flip(good, 46 + len(fw) + 2), **hybrid},
        {"id": "E_SIG signature ml manquante",
         "blob": pack_image(parsed["header"], parsed["payload"], parsed["sigs"][:1]), **hybrid},
        {"id": "E_SIG clé absente", "blob": good, "pk": None},
        {"id": "E_HASH contenu modifié", "blob": _flip(good, 46), **hybrid},
        {"id": "E_VERSION rejeu", "blob": good, "state": DeviceState(9, 0), **hybrid},
        {"id": "simple accepte", "blob": sign_image(fw, 6, ED25519, sk_ed1), "pk": pk_ed1,
         "policy": "any"},
        {"id": "racine accepte", "blob": with_cert, **rooted},
        {"id": "racine E_CERT fmt1", "blob": good, **rooted},
        {"id": "racine E_CERT autre racine", "blob": with_cert, "pk": None, "root_pk": other_root_pk},
        {"id": "racine E_CERT racine vide", "blob": with_cert, "pk": None, "root_pk": (b"", b"")},
        {"id": "racine E_REVOKED", "blob": with_cert, "state": DeviceState(0, 2), **rooted},
        {"id": "racine E_VERSION", "blob": with_cert, "state": DeviceState(6, 1), **rooted},
    ]


def _run(case: dict[str, Any], directory: Path, trace: Any) -> tuple[Any, bytes | None, bytes | None]:
    directory.mkdir()
    state_path, slot_path = directory / "state.json", directory / "slot.bin"
    if "state" in case:
        save(case["state"], state_path)
    result = boot(
        case["blob"], case["pk"], state_path, slot_path,
        policy=case.get("policy", "hybrid"), root_pk=case.get("root_pk"), trace=trace,
    )
    state = state_path.read_bytes() if state_path.exists() else None
    slot = slot_path.read_bytes() if slot_path.exists() else None
    return result, state, slot


def test_same_decisions_with_and_without_trace(
    hyb44: dict[str, Any], root_setup: dict[str, Any], single_alg_keys: dict, tmp_path: Path
) -> None:
    """Chaque cas : même décision, même code, même message, mêmes fichiers avec et sans trace."""
    seen_codes = set()
    for index, case in enumerate(_cases(hyb44, root_setup, single_alg_keys)):
        recorder = Recorder()
        without = _run(case, tmp_path / f"{index}_sans", None)
        with_trace = _run(case, tmp_path / f"{index}_avec", recorder)
        assert with_trace == without, case["id"]
        expected = re.search(r"E_[A-Z]+", case["id"])
        assert without[0][1] == (expected.group(0) if expected else ""), case["id"]
        assert recorder.numbers[0] == 0 and recorder.numbers[-1] == 8, case["id"]
        seen_codes.add(without[0][1])
    assert seen_codes == {"", "E_FORMAT", "E_ALG", "E_CERT", "E_REVOKED", "E_SIG", "E_HASH", "E_VERSION"}


def test_existing_suite_passes_in_trace_equivalence_mode() -> None:
    """Toute la suite existante, chaque boot() exécuté sans puis avec trace et comparé (conftest)."""
    env = {**os.environ, "SBPQ_TRACE_EQUIVALENCE": "1", "PYTHONIOENCODING": "utf-8"}
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "--ignore=tests/test_trace.py", "tests"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
    )
    assert completed.returncode == 0, completed.stdout[-2000:]
    assert re.search(r"\b\d+ passed\b", completed.stdout)
    assert "failed" not in completed.stdout


def test_accepted_image_traces_every_step(hyb44: dict[str, Any], tmp_path: Path) -> None:
    """Image acceptée : étapes 0 à 8 dans l'ordre ; l'étape 4 donne le résultat de chaque signature."""
    recorder = Recorder()
    img = sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"])
    ok, _, _ = boot(img, hyb44["pk"], tmp_path / "s.json", tmp_path / "slot", trace=recorder)
    assert ok
    assert recorder.numbers == [0, 1, 2, 3, 4, 5, 6, 7, 8]
    assert [e[2] for e in recorder.events] == ["INFO"] + ["OK"] * 7 + ["INFO"]
    _, _, _, step4 = recorder.step(4)
    assert step4["signatures attendues"] == "2 : ED25519 (64 octets) puis MLDSA44 (2420 octets)"
    assert step4["signatures reçues"] == "2 (64 + 2420 octets)"
    assert step4["signature ED25519"].startswith("valide en ")
    assert step4["signature MLDSA44"].startswith("valide en ")
    assert step4["durée"].endswith(" ms")
    _, _, _, step6 = recorder.step(6)
    assert step6["règle"] == "la version doit être strictement supérieure au compteur"
    assert (step6["version de l'image"], step6["compteur"]) == ("6", "0")
    assert recorder.step(8)[3]["compteur de version"] == "6"


def test_refusal_stops_and_state_unchanged(hyb44: dict[str, Any], tmp_path: Path) -> None:
    """Refus à l'étape 4 : code, raison, mention des contrôles non exécutés, état après = état avant."""
    recorder = Recorder()
    state_path, slot_path = tmp_path / "s.json", tmp_path / "slot"
    save(DeviceState(5, 0), state_path)
    img = _flip(sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"]), 9)
    ok, code, message = boot(img, hyb44["pk"], state_path, slot_path, trace=recorder)
    assert (ok, code) == (False, "E_SIG")
    assert recorder.numbers == [0, 1, 2, 3, 4, 8]
    _, _, result, details = recorder.step(4)
    assert result == "ÉCHEC"
    assert details["code"] == "E_SIG" and details["raison"] == message
    assert details["suite"] == NOT_EXECUTED
    assert recorder.step(0)[3] == recorder.step(8)[3]


def test_hybrid_trace_shows_both_results_without_short_circuit(
    hyb44: dict[str, Any], tmp_path: Path
) -> None:
    """Signature Ed25519 altérée : la trace montre Ed25519 INVALIDE et ML-DSA quand même calculée."""
    recorder = Recorder()
    fw = b"fw"
    img = _flip(sign_image(fw, 6, HYB_ED_MLDSA44, hyb44["sk"]), 46 + len(fw) + 2)
    ok, code, _ = boot(img, hyb44["pk"], tmp_path / "s.json", tmp_path / "slot", trace=recorder)
    assert (ok, code) == (False, "E_SIG")
    details = recorder.step(4)[3]
    assert details["signature ED25519"].startswith("INVALIDE")
    assert details["signature MLDSA44"].startswith("valide")


def test_certificate_step_details(
    hyb44: dict[str, Any], root_setup: dict[str, Any], tmp_path: Path
) -> None:
    """Étape 3 : racine, signatures racine, alg certificat / en-tête, epoch / min_epoch."""
    img = sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"], cert=root_setup["cert"])
    recorder = Recorder()
    ok, _, _ = boot(img, None, tmp_path / "a.json", tmp_path / "a.slot",
                    root_pk=root_setup["root_pk"], trace=recorder)
    assert ok
    details = recorder.step(3)[3]
    assert details["racine Ed25519"].startswith("32 octets, début ")
    assert details["racine ML-DSA"].startswith("1312 octets, début ")
    assert details["signature racine ED25519"].startswith("valide")
    assert details["signature racine MLDSA44"].startswith("valide")
    assert details["alg du certificat / de l'en-tête"] == "4 / 4"
    assert details["epoch du certificat / min_epoch"] == "1 / 0"

    save(DeviceState(0, 2), tmp_path / "b.json")
    recorder = Recorder()
    ok, code, _ = boot(img, None, tmp_path / "b.json", tmp_path / "b.slot",
                       root_pk=root_setup["root_pk"], trace=recorder)
    assert (ok, code) == (False, "E_REVOKED")
    _, _, result, details = recorder.step(3)
    assert result == "ÉCHEC" and details["epoch du certificat / min_epoch"] == "1 / 2"


def _private_key_leaks(text: str, secret: bytes) -> list[int]:
    """Positions des fenêtres de 8 octets du secret retrouvées dans le texte (hexadécimal)."""
    leaks = []
    for i in range(len(secret) - 7):
        window = secret[i : i + 8]
        if window.hex() in text or window.hex(" ") in text:
            leaks.append(i)
    return leaks


def test_trace_never_receives_private_key_bytes(
    hyb44: dict[str, Any], root_setup: dict[str, Any], single_alg_keys: dict, tmp_path: Path
) -> None:
    """Signataire et bootloader : aucun octet brut transmis, aucune fenêtre de clé privée en hexadécimal.

    Pour ML-DSA, les 32 premiers octets de la clé privée (rho) sont aussi le début de la clé
    publique : ils sont publics et exclus de la recherche.
    """
    recorder = Recorder()
    pk65_ed, sk65_ed = SCHEME_ED25519.keygen()
    pk65_ml, sk65_ml = SCHEME_MLDSA65.keygen()
    _, root65 = generate_root(65)
    cert65 = issue_certificate(root65, 1, 1, HYB_ED_MLDSA65, pk65_ed, pk65_ml)
    sk_single_ed = single_alg_keys[ED25519][1]
    sk_single_ml = single_alg_keys[MLDSA44][1]
    images = [
        sign_image(b"a", 1, ED25519, sk_single_ed, trace=recorder),
        sign_image(b"b", 1, MLDSA44, sk_single_ml, trace=recorder),
        sign_image(b"c", 1, HYB_ED_MLDSA44, hyb44["sk"], trace=recorder),
        sign_image(b"d", 1, HYB_ED_MLDSA65, (sk65_ed, sk65_ml), cert=cert65, trace=recorder),
    ]
    boot(images[2], hyb44["pk"], tmp_path / "s.json", tmp_path / "slot", trace=recorder)
    text = recorder.text()
    assert len(recorder.events) > 20
    for secret in (sk_single_ed, hyb44["sk"][0], sk65_ed, root_setup["root_keys"].sk_ed):
        assert _private_key_leaks(text, secret) == []
    for secret in (sk_single_ml, hyb44["sk"][1], sk65_ml, root_setup["root_keys"].sk_ml):
        assert _private_key_leaks(text, secret[32:]) == []
        assert secret.hex() not in text


def test_signer_trace_does_not_change_image(single_alg_keys: dict, hyb44: dict[str, Any]) -> None:
    """Ed25519 (déterministe) : image identique ; hybride : même en-tête, même contenu, deux signatures."""
    sk = single_alg_keys[ED25519][1]
    recorder = Recorder()
    assert sign_image(b"fw", 6, ED25519, sk, trace=recorder) == sign_image(b"fw", 6, ED25519, sk)
    assert recorder.numbers == [1, 2, 3, 4, 5, 6]

    recorder = Recorder()
    traced = unpack_image(sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"], trace=recorder))
    plain = unpack_image(sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"]))
    assert traced["header"] == plain["header"] and traced["payload"] == plain["payload"]
    assert [len(s) for s in traced["sigs"]] == [len(s) for s in plain["sigs"]] == [64, 2420]
    assert recorder.numbers == [1, 2, 3, 4, 5, 5, 6]


def test_signer_trace_details(hyb44: dict[str, Any], root_setup: dict[str, Any]) -> None:
    """SHA-256 complet, en-tête annoté, message signé, tailles et durées, positions des blocs."""
    recorder = Recorder()
    image = sign_image(b"FIRMWARE v6", 6, HYB_ED_MLDSA44, hyb44["sk"], cert=root_setup["cert"],
                       trace=recorder)
    parsed = unpack_image(image)
    assert recorder.step(2)[3]["sha256"] == parsed["sha256"].hex()
    header = recorder.step(3)[3]
    assert header["octets  6 à  9 version"] == "00 00 00 06  = 6"
    assert header["octet    5 alg"] == "04  = 4 (HYB_ED_MLDSA44)"
    assert header["en-tête complet"] == parsed["header"].hex(" ")
    assert recorder.step(4)[3]["message"] == "les 46 octets de l'en-tête"
    sigs = [e for e in recorder.events if e[0] == 5]
    assert [e[3]["taille de la signature"] for e in sigs] == ["64 octets", "2420 octets"]
    assert all(e[3]["durée"].endswith(" ms") for e in sigs)
    layout = recorder.step(6)[3]
    assert layout["en-tête"] == "octets 0 à 45 (46 octets)"
    assert layout["certificat"] == f"octets 59 à {59 + len(root_setup['cert']) - 1} ({len(root_setup['cert'])} octets)"
    assert layout["signature 2"] == f"octets {len(image) - 2420} à {len(image) - 1} (2420 octets)"
    assert layout["taille de l'image écrite"] == f"{len(image)} octets"


def test_cli_verbose_bootloader_and_signer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI : --verbose détaille les étapes ; sans --verbose, une seule ligne de résultat."""
    monkeypatch.setattr(signer, "DEFAULT_PUBLISHED_PATH", tmp_path / "published.json")
    keys = tmp_path / "keys"
    assert signer.main(["keygen", "--alg", "ED25519", "--out", str(keys)]) == 0
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"FIRMWARE")
    capsys.readouterr()
    assert signer.main(["sign", "--firmware", str(fw), "--version", "3", "--alg", "ED25519",
                        "--key", str(keys / "ed25519"), "--out", str(tmp_path / "img.bin"),
                        "--verbose"]) == 0
    out = capsys.readouterr().out
    assert "[0] Version publiée : OK" in out and "[7] Écriture du fichier : OK" in out
    assert "octets  6 à  9 version : 00 00 00 03  = 3" in out
    sk = (keys / "ed25519" / "signing.key").read_bytes()
    assert _private_key_leaks(out, sk) == []

    common = ["--image", str(tmp_path / "img.bin"), "--pubkey", str(keys / "ed25519"),
              "--policy", "any", "--slot", str(tmp_path / "slot")]
    assert bootloader.main([*common, "--state", str(tmp_path / "a.json"), "--verbose"]) == 0
    out = capsys.readouterr().out
    assert "[4] Signatures sur l'en-tête : OK" in out and out.rstrip().endswith("ACCEPTÉ v3")
    assert bootloader.main([*common, "--state", str(tmp_path / "b.json")]) == 0
    assert capsys.readouterr().out == "ACCEPTÉ v3\n"


def test_pause_inactive_without_option() -> None:
    """Sans --pause (ou sans --verbose), aucune attente ; une entrée fermée ne bloque pas."""
    def forbidden(_prompt: str) -> str:
        raise AssertionError("pause demandée sans l'option")

    lines: list[str] = []
    console_trace(out=lines.append, ask=forbidden)(1, "x", "OK", {"a": "b"})
    for narrator in (Narrator(True, False, lines.append, forbidden),
                     Narrator(False, True, lines.append, forbidden)):
        narrator.section("un")
        narrator.say("explication")
        narrator.section("deux")
        if narrator.trace is not None:
            narrator.trace(1, "x", "OK", {})
    wait_enter(False, forbidden)

    def closed(_prompt: str) -> str:
        raise EOFError

    wait_enter(True, closed)


def test_pause_active_with_option() -> None:
    """Avec --verbose --pause : une attente après chaque étape et entre deux parties."""
    prompts: list[str] = []
    narrator = Narrator(True, True, lambda _l: None, lambda p: prompts.append(p) or "")
    narrator.section("un")
    assert prompts == []
    narrator.section("deux")
    narrator.trace(1, "x", "OK", {})
    assert prompts == [PAUSE_PROMPT, PAUSE_PROMPT]


def test_run_demo_pause_only_with_both_options(monkeypatch: pytest.MonkeyPatch) -> None:
    """run_demo : options transmises aux scénarios ; attente seulement avec --verbose --pause."""
    sys.path.insert(0, str(REPO_ROOT / "demo"))
    try:
        import run_demo
    finally:
        sys.path.pop(0)
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        calls.append(cmd[2:])
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(run_demo.subprocess, "run", fake_run)

    def forbidden(_prompt: str) -> str:
        raise AssertionError("pause demandée sans l'option")

    assert run_demo.main([], ask=forbidden) == 0
    assert run_demo.main(["--pause"], ask=forbidden) == 0
    assert run_demo.main(["--verbose"], ask=forbidden) == 0
    prompts: list[str] = []
    assert run_demo.main(["--verbose", "--pause"], ask=lambda p: prompts.append(p) or "") == 0
    assert len(prompts) == len(run_demo.SCENARIOS) - 1
    assert calls[0] == [] and calls[5] == [] and calls[10] == ["--verbose"]
    assert calls[15] == ["--verbose", "--pause"]


def _demo(*options: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "demo" / "run_demo.py"), *options],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
        stdin=subprocess.DEVNULL, timeout=300,
    )


@pytest.fixture(scope="module")
def verbose_demo() -> list[str]:
    """Sortie de run_demo.py --verbose découpée par scénario."""
    completed = _demo("--verbose")
    assert completed.returncode == 0, completed.stdout[-2000:] + completed.stderr[-2000:]
    out = completed.stdout
    assert PAUSE_PROMPT.strip() not in out
    assert str(REPO_ROOT) not in out
    return out.split("=== SCÉNARIO ")[1:]


def test_demo_without_option_matches_saved_output() -> None:
    """Sans option, la sortie est celle de report/sortie_demo.txt (hors ligne d'en-tête)."""
    completed = _demo()
    assert completed.returncode == 0
    saved = (REPO_ROOT / "report" / "sortie_demo.txt").read_text(encoding="utf-8").splitlines()[1:]
    assert completed.stdout.splitlines() == saved


def test_verbose_demo_has_three_parts_per_scenario(verbose_demo: list[str]) -> None:
    """Chaque scénario : attaquant, bootloader, conclusion, dans cet ordre."""
    assert len(verbose_demo) == 5
    for text in verbose_demo:
        positions = [text.index(f"--- {title} ---") for title in
                     ("Ce que fait l'attaquant", "Ce que voit le bootloader", "Conclusion")]
        assert positions == sorted(positions)


def test_verbose_demo_scenario_1(verbose_demo: list[str]) -> None:
    text = verbose_demo[0]
    assert "octets 6 à 9 (champ version) : 00 00 00 01  ->  00 00 00 06" in text
    assert "contenu identique dans l'image falsifiée : oui" in text
    assert "signature recopiée telle quelle : oui" in text
    assert "ATTAQUE RÉUSSIE" in text


def test_verbose_demo_scenario_2(verbose_demo: list[str]) -> None:
    text = verbose_demo[1]
    assert "octets 6 à 9 (champ version) : 00 00 00 01  ->  00 00 00 06" in text
    assert "[4] Signatures sur l'en-tête : ÉCHEC" in text
    assert re.search(r"message vérifié\s+: les 46 octets de l'en-tête", text)
    assert re.search(r"signature ED25519\s+: INVALIDE", text)
    assert re.search(r"version de l'image\s+: 1\n\s+compteur\s+: 5", text)
    assert "DÉFENSE RÉUSSIE" in text


def test_verbose_demo_scenario_3(verbose_demo: list[str]) -> None:
    text = verbose_demo[2]
    assert re.search(r"signatures attendues\s+: 2 : ED25519 \(64 octets\) puis MLDSA44 \(2420 octets\)", text)
    assert re.search(r"signatures reçues\s+: 1 \(64 octets\)", text)
    assert re.search(r"signatures reçues\s+: 1 \(2420 octets\)", text)
    assert re.search(r"alg annoncé\s+: 1 \(ED25519\)", text)
    assert "[2] Politique d'algorithme : ÉCHEC" in text


def test_verbose_demo_scenario_4(verbose_demo: list[str]) -> None:
    text = verbose_demo[3]
    assert re.search(r"epoch du certificat / min_epoch\s+: 1 / 0", text)
    assert re.search(r"epoch du certificat / min_epoch\s+: 1 / 2", text)
    assert re.search(r"epoch du certificat / min_epoch\s+: 2 / 2", text)
    assert re.search(r"code\s+: E_REVOKED", text)
    assert "min_epoch 0 -> 2" in text
    assert "objet 2 : compteur 4, min_epoch 0" in text


def test_verbose_demo_scenario_5(verbose_demo: list[str]) -> None:
    text = verbose_demo[4]
    assert "ED25519 sans certificat : 46 + 2 + 64 = 112" in text
    assert "HYB_ED_MLDSA44 avec certificat : 46 + 2 + 3841 + 2 + 64 + 2 + 2420 = 6377" in text
    assert "HYB_ED_MLDSA65 avec certificat : 46 + 2 + 5370 + 2 + 64 + 2 + 3309 = 8795" in text


def test_unreadable_state_same_exception_with_trace(hyb44: dict[str, Any], tmp_path: Path) -> None:
    """État illisible : même ValueError avec et sans trace ; la trace l'affiche comme illisible."""
    state_path = tmp_path / "s.json"
    state_path.write_text("{pas du json", encoding="utf-8")
    img = sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"])
    with pytest.raises(ValueError):
        boot(img, hyb44["pk"], state_path, tmp_path / "slot")
    recorder = Recorder()
    with pytest.raises(ValueError):
        boot(img, hyb44["pk"], state_path, tmp_path / "slot", trace=recorder)
    assert recorder.step(0)[3]["compteur de version"].startswith("illisible")
    assert not (tmp_path / "slot").exists()


def test_display_helpers(tmp_path: Path) -> None:
    """Aides d'affichage des scénarios : positions, différences, état, options."""
    from secureboot_pq.trace import (
        abbrev,
        changed_offsets,
        field_offset,
        parse_demo_args,
        preview,
        state_line,
    )

    assert field_offset("version") == (6, 4)
    assert field_offset("sha256") == (14, 32)
    with pytest.raises(KeyError):
        field_offset("inconnu")
    assert changed_offsets(b"abcd", b"abXd") == [2]
    with pytest.raises(ValueError):
        changed_offsets(b"ab", b"abc")
    assert preview(b"") == "vide (0 octet)"
    assert preview(b"x" * 50).endswith(" ...")
    assert abbrev(b"") == "0 octet" and abbrev(None).startswith("absent")
    assert state_line(tmp_path / "s.json", tmp_path / "slot") == "compteur 0, min_epoch 0, slot vide"
    save(DeviceState(3, 1), tmp_path / "s.json")
    (tmp_path / "slot").write_bytes(b"FW")
    assert state_line(tmp_path / "s.json", tmp_path / "slot") == "compteur 3, min_epoch 1, slot 2 octets : b'FW'"
    assert not parse_demo_args(None, "x").verbose
    narrator = parse_demo_args(["--verbose", "--pause"], "x")
    assert narrator.verbose and narrator.pause
    assert not parse_demo_args(["--pause"], "x").pause


def test_unpack_layout_covers_image_contiguously(
    hyb44: dict[str, Any], root_setup: dict[str, Any]
) -> None:
    """unpack_image relève chaque bloc à sa position : blocs contigus, de 0 à la fin de l'image."""
    image = sign_image(b"fw", 6, HYB_ED_MLDSA44, hyb44["sk"], cert=root_setup["cert"])
    layout = unpack_image(image)["layout"]
    assert [name for name, _, _ in layout] == [
        "en-tête", "contenu", "longueur du certificat", "certificat",
        "longueur de la signature 1", "signature 1", "longueur de la signature 2", "signature 2",
    ]
    position = 0
    for _, start, length in layout:
        assert start == position
        position += length
    assert position == len(image)


def test_format_step_shows_unpack_layout(hyb44: dict[str, Any], tmp_path: Path) -> None:
    """Étape 1 : la trace reprend le découpage réel de unpack_image (blocs, positions, longueurs)."""
    fw = b"firmware"
    image = sign_image(fw, 6, HYB_ED_MLDSA44, hyb44["sk"])
    recorder = Recorder()
    boot(image, hyb44["pk"], tmp_path / "s.json", tmp_path / "slot", trace=recorder)
    details = recorder.step(1)[3]
    for name, start, length in unpack_image(image)["layout"]:
        assert details[name] == f"octets {start} à {start + length - 1} ({length} octets)"
    assert details["contenu"] == f"octets 46 à {46 + len(fw) - 1} ({len(fw)} octets)"
    assert details["longueur de la signature 1"] == f"octets {46 + len(fw)} à {46 + len(fw) + 1} (2 octets)"
    assert details["certificat"] == "absent (fmt=1)"
