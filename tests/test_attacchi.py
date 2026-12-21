#!/usr/bin/env python3
"""Controllo di uscita della campagna: registro e categorie OWASP.

Verifica `data/<ATTACK_LOG_FILE>` prodotto dalla campagna e `results/run_test.json`
della run di test: colonne esatte, timestamp UTC, IP del pool attacker, finestre
temporali e categorie OWASP Top 10:2025 ammesse. Se gli artefatti non ci sono,
i test vengono saltati con un messaggio esplicito.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

# `requests` è installato nel container attacker ma non necessariamente sull'host
# di test: si inietta uno stub minimo, perché le richieste reali sono sostituite.
try:
    import requests  # noqa: F401
except ModuleNotFoundError:
    _requests_stub = types.ModuleType("requests")
    _requests_stub.RequestException = RuntimeError  # type: ignore[attr-defined]
    sys.modules["requests"] = _requests_stub

from attacchi import campagna, challenges
from tests.test_traffico import ip_pool, load_config, parse_utc

# Colonne esatte del registro, nell'ordine previsto.
CSV_COLUMNS = [
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
]

# Categorie OWASP Top 10:2025 verificate: SQL injection (anche UNION),
# command injection e XSS (riflesso e persistente) in A05 Injection (il 2025
# include lo XSS); IDOR, accesso senza token e verb tampering in A01 Broken
# Access Control; ffuf/nikto e divulgazione di .git/config in A02 Security
# Misconfiguration; credenziali errate in A07 Authentication Failures.
ALLOWED_CATEGORIES = {
    "A05:2025 Injection",
    "A01:2025 Broken Access Control",
    "A02:2025 Security Misconfiguration",
    "A07:2025 Authentication Failures",
}


class AttacchiTest(unittest.TestCase):
    """Verifica il registro della campagna contro la finestra della run di test."""

    @classmethod
    def setUpClass(cls) -> None:
        root = Path(__file__).resolve().parent.parent
        config = load_config(root / "config.env")
        log_path = root / config["DATA_DIR"] / config["ATTACK_LOG_FILE"]
        manifest_path = root / config["RESULTS_DIR"] / "run_test.json"
        if not log_path.is_file() or not manifest_path.is_file():
            raise unittest.SkipTest(
                f"artefatti Fase 3 assenti ({log_path.name} e/o {manifest_path.name}): "
                "esegui prima scripts/01_genera_traffico.sh test"
            )
        cls.config = config
        cls.manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
        with log_path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            cls.header = reader.fieldnames
            cls.rows = list(reader)
        cls.attacker_ips = ip_pool(
            config["ATTACKER_IP_PREFIX"],
            int(config["ATTACKER_IP_START"]),
            int(config["ATTACKER_IP_END"]),
        )
        # Il suffisso delle chiavi viene dal profilo della run (PROD/DEV): non esistono chiavi _TEST.
        suffix = str(cls.manifest["profile"]).upper()
        cls.window_start = parse_utc(cls.manifest["start_run_utc"]) + timedelta(
            seconds=int(config[f"ATTACK_START_DELAY_{suffix}"])
        )
        cls.window_end = parse_utc(cls.manifest["planned_end_utc"]) - timedelta(
            seconds=int(config[f"ATTACK_END_MARGIN_{suffix}"])
        )

    def test_registro_non_vuoto(self) -> None:
        """La campagna deve aver registrato almeno un episodio."""
        self.assertGreater(len(self.rows), 0, "registro attacchi vuoto")

    def test_colonne_esatte(self) -> None:
        """L'header deve avere esattamente le colonne previste, nell'ordine dato."""
        self.assertEqual(self.header, CSV_COLUMNS)

    def test_timestamp_utc(self) -> None:
        """Ogni riga ha inizio/fine UTC ISO8601 con inizio non successivo alla fine."""
        for number, row in enumerate(self.rows, start=2):
            start = parse_utc(row["inizio_utc"])
            end = parse_utc(row["fine_utc"])
            self.assertLessEqual(start, end, f"riga {number}: inizio successivo alla fine")

    def test_ip_nel_pool_attaccante(self) -> None:
        """L'IP simulato di ogni episodio appartiene al pool ATTACKER_IP_*."""
        for number, row in enumerate(self.rows, start=2):
            self.assertIn(row["ip_attaccante"], self.attacker_ips, f"riga {number}: IP fuori dal pool")

    def test_finestra_temporale(self) -> None:
        """Ogni episodio cade nella finestra start+delay .. planned_end-margin della run test."""
        for number, row in enumerate(self.rows, start=2):
            start = parse_utc(row["inizio_utc"])
            end = parse_utc(row["fine_utc"])
            self.assertGreaterEqual(start, self.window_start, f"riga {number}: inizio prima della finestra")
            self.assertLessEqual(end, self.window_end, f"riga {number}: fine dopo la finestra")

    def test_categorie_owasp_ammesse(self) -> None:
        """Ogni riga usa una categoria verificata della OWASP Top 10:2025."""
        for number, row in enumerate(self.rows, start=2):
            self.assertIn(row["categoria_owasp"], ALLOWED_CATEGORIES, f"riga {number}: categoria non ammessa")

    def test_bersaglio_solo_target_url(self) -> None:
        """Nessun episodio punta a un host diverso da TARGET_URL."""
        target_host = urlsplit(self.config["TARGET_URL"]).netloc
        for number, row in enumerate(self.rows, start=2):
            self.assertEqual(
                urlsplit(row["bersaglio"]).netloc, target_host,
                f"riga {number}: bersaglio esterno {row['bersaglio']!r}",
            )


class _OrologioFinto:
    """Clock di test che avanza di un secondo per chiamata, senza attendere davvero."""

    def __init__(self, inizio: datetime) -> None:
        self.corrente = inizio

    def __call__(self) -> datetime:
        self.corrente += timedelta(seconds=1)
        return self.corrente


class CampagnaRealisticaTest(unittest.TestCase):
    """Verifica la modalità realistica senza lanciare strumenti né richieste reali."""

    # Elenco documentato per ATTACK_REALISTIC_PATHS: usato come fixture finché
    # @infra non aggiunge la chiave a config.env; se presente, si legge da lì.
    PATHS_FIXTURE = (
        "/api/BasketItems", "/api/Products", "/api/Products/19", "/api/Products/30",
        "/rest/basket/8", "/rest/products/3/reviews", "/rest/products/34/reviews",
        "/rest/products/search",
    )

    @classmethod
    def setUpClass(cls) -> None:
        root = Path(__file__).resolve().parent.parent
        cls.config: dict[str, str] = load_config(root / "config.env")
        raw = cls.config.get("ATTACK_REALISTIC_PATHS", "")
        cls.paths: tuple[str, ...] = (
            tuple(item.strip() for item in raw.split(",") if item.strip())
            if raw else cls.PATHS_FIXTURE
        )

    def _esegui(self, tmp: str, modalita: str) -> list[dict[str, str]]:
        """Esegue main() con clock finto e I/O di rete/pause neutralizzati."""
        inizio = datetime.now(timezone.utc)
        env = dict(self.config)
        env.update({
            "ATTACK_REALISTIC_MODE": modalita,
            "ATTACK_REALISTIC_PATHS": ",".join(self.paths),
            "ATTACK_OUT_DIR": tmp,
            "ATTACK_DEADLINE_UTC": campagna._stamp(inizio + timedelta(seconds=90)),
        })
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(campagna, "_utc_now", new=_OrologioFinto(inizio)), \
                mock.patch.object(campagna, "_pause", new=lambda *_: None), \
                mock.patch.object(campagna, "_execute", new=lambda *_: None):
            campagna.main()
        log_path = Path(tmp) / self.config["ATTACK_LOG_FILE"]
        with log_path.open(newline="", encoding="utf-8") as handle:
            return list(csv.DictReader(handle))

    def test_modalita_realistica_path_noti(self) -> None:
        """In modalità 1 ogni bersaglio usa un path presente nella lista di config."""
        with tempfile.TemporaryDirectory() as tmp:
            rows = self._esegui(tmp, "1")
        self.assertGreaterEqual(len(rows), len(campagna.ATTACKS), "campagna incompleta")
        for number, row in enumerate(rows, start=2):
            path = urlsplit(row["bersaglio"]).path
            self.assertIn(path, self.paths, f"riga {number}: path {path!r} non nella lista")

    def test_modalita_realistica_parametri_e_ip(self) -> None:
        """Query/payload restano malevoli, IP nel pool e righe slow con durata > 0."""
        with tempfile.TemporaryDirectory() as tmp:
            rows = self._esegui(tmp, "1")
        pool = ip_pool(
            self.config["ATTACKER_IP_PREFIX"],
            int(self.config["ATTACKER_IP_START"]),
            int(self.config["ATTACKER_IP_END"]),
        )
        slow = 0
        for number, row in enumerate(rows, start=2):
            self.assertIn(row["ip_attaccante"], pool, f"riga {number}: IP fuori dal pool")
            if row["tipo_attacco"].endswith("-slow"):
                slow += 1
                self.assertGreater(
                    parse_utc(row["fine_utc"]), parse_utc(row["inizio_utc"]),
                    f"riga {number}: episodio slow senza durata",
                )
        self.assertGreater(slow, 0, "nessun episodio slow registrato")

    def test_parametri_attacco_preservati(self) -> None:
        """Sostituire il path non cancella la query sqlmap né la keyword ffuf."""
        seed = int(self.config["SEED_ATTACK"])
        for runner, query in (("sqlmap.sh", "q=test"), ("ffuf.sh", "q=FUZZ")):
            attack = next(item for item in campagna.ATTACKS if item.runner == runner)
            url = campagna._realistic_path(attack, 0, seed, self.paths)
            parts = urlsplit(url)
            self.assertIn(parts.path, self.paths)
            self.assertEqual(parts.query, query)
            self.assertEqual(url, campagna._realistic_path(attack, 0, seed, self.paths))

    def test_modalita_0_resta_storica(self) -> None:
        """Senza modalità realistica i percorsi storici (es. /FUZZ) restano invariati."""
        with tempfile.TemporaryDirectory() as tmp:
            rows = self._esegui(tmp, "0")
        paths = {urlsplit(row["bersaglio"]).path for row in rows}
        self.assertIn("/FUZZ", paths, "modalità 0 ha perso il path ffuf storico")


# Episodi challenge: gruppo payload, chiave categoria campagna e tipo attacco.
CHALLENGE_ATTACKS = (
    ("config", "info_disclosure", "juice-challenges-config"),
    ("access", "broken_access", "juice-challenges-access"),
    ("auth", "auth_failure", "juice-challenges-auth"),
    ("injection", "sqli_union", "juice-challenges-injection"),
)


class ChallengeCampagnaTest(unittest.TestCase):
    """Verifica integrazione degli episodi challenge nella campagna."""

    def test_episodi_challenge_presenti(self) -> None:
        by_type = {attack.attack_type: attack for attack in campagna.ATTACKS}
        self.assertEqual(
            [attack.attack_type for attack in campagna.ATTACKS[:4]],
            [attack_type for _, _, attack_type in CHALLENGE_ATTACKS],
        )
        for group, category, attack_type in CHALLENGE_ATTACKS:
            attack = by_type[attack_type]
            self.assertEqual(attack.tool, "challenges")
            self.assertEqual(attack.attack_type, attack_type)
            self.assertEqual(attack.category, category)
            self.assertEqual(attack.runner, "challenges.py")
            self.assertEqual(attack.path, "/")
            self.assertEqual(attack.payload, group)
            self.assertIn(campagna.CATEGORY[attack.category], ALLOWED_CATEGORIES)

    def test_wrapper_runner_python(self) -> None:
        attack = next(item for item in campagna.ATTACKS if item.runner == "challenges.py")
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(campagna.subprocess, "run", return_value=completed) as run:
            campagna._wrapper(attack, "http://nginx:8080/path", "10.66.0.7", 12.0)
        command = run.call_args.args[0]
        self.assertEqual(command, [
            sys.executable,
            str(campagna.SCRIPT_DIR / "challenges.py"),
            "http://nginx:8080/path",
            "10.66.0.7",
            attack.payload,
        ])
        self.assertTrue(run.call_args.kwargs["capture_output"])
        self.assertTrue(run.call_args.kwargs["text"])
        self.assertEqual(run.call_args.kwargs["timeout"], 12.0)
        self.assertFalse(run.call_args.kwargs["check"])

    def test_execute_delega_wrapper(self) -> None:
        attack = next(item for item in campagna.ATTACKS if item.runner == "challenges.py")
        with mock.patch.object(campagna, "_wrapper") as wrapper:
            campagna._execute(attack, "http://nginx:8080/", "10.66.0.7", 5.0)
        wrapper.assert_called_once_with(attack, "http://nginx:8080/", "10.66.0.7", 5.0)


def _fake_jwt() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"email": "challenger@example.com"}).encode("utf-8")
    ).decode().rstrip("=")
    return f"{header}.{payload}.firma"


class _FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("risposta senza JSON")
        return self._payload


class _FakeSession:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        path = urlsplit(url).path
        if path == "/rest/captcha/":
            return _FakeResponse(200, {"captchaId": 1, "captcha": "1+1", "answer": "2"})
        if path == "/api/Users" and method == "POST":
            return _FakeResponse(201, {"id": 1})
        if path == "/rest/user/login" and method == "POST":
            return _FakeResponse(200, {"authentication": {"token": _fake_jwt(), "bid": 2}})
        if path == "/rest/user/security-question":
            return _FakeResponse(200, {"question": {"id": 1, "question": "?"}})
        if path == "/support/logs/":
            return _FakeResponse(200, text='<a href="access.log.2026-01-01">log</a>')
        return _FakeResponse(200, {})


class ChallengesTest(unittest.TestCase):
    """Verifica i gruppi HTTP delle challenge con sessioni finte, senza rete."""

    TARGET = "http://nginx:8080/percorso/qualsiasi"
    ORIGIN = "http://nginx:8080"
    IP = "10.66.0.7"

    def _esegui_gruppo(
        self, group: str, timeout: str | None = "4.5",
    ) -> tuple[int, _FakeSession, str]:
        fake = _FakeSession()
        env = {} if timeout is None else {"CHALLENGE_TIMEOUT_SEC": timeout}
        stderr = io.StringIO()
        with mock.patch.object(challenges, "_new_session", return_value=fake), \
                mock.patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stderr(stderr):
            code = challenges.main([self.TARGET, self.IP, group])
        return code, fake, stderr.getvalue()

    def test_gruppi_solo_origine_xff_timeout_senza_redirect(self) -> None:
        for group in challenges.GROUPS:
            code, fake, stderr = self._esegui_gruppo(group)
            self.assertEqual(code, 0, f"gruppo {group}: uscita {code}")
            self.assertTrue(fake.calls, f"gruppo {group}: nessuna richiesta")
            for call in fake.calls:
                parts = urlsplit(call["url"])
                self.assertEqual(f"{parts.scheme}://{parts.netloc}", self.ORIGIN)
                self.assertEqual(call["headers"]["X-Forwarded-For"], self.IP)
                self.assertIs(call["allow_redirects"], False)
                self.assertEqual(call["timeout"], 4.5)
            lines = stderr.strip().splitlines()
            self.assertEqual(len(lines), len(challenges.GROUPS[group]))
            for slug, _ in challenges.GROUPS[group]:
                self.assertTrue(
                    any(f"[challenges] {group}/{slug} status=" in line for line in lines),
                    f"riga mancante per {group}/{slug}: {lines}",
                )

    def test_correzioni_live(self) -> None:
        """Copre backup .md, campi new/repeat e UNION a 10 colonne."""
        _, fake_config, _ = self._esegui_gruppo("config")
        config_paths = [urlsplit(call["url"]).path for call in fake_config.calls]
        self.assertIn("/ftp/package.json.bak%2500.md", config_paths)
        self.assertNotIn("/ftp/package.json.bak%2500.adoc", config_paths)

        _, fake_auth, _ = self._esegui_gruppo("auth")
        reset_bodies = [
            json.loads(call["data"])
            for call in fake_auth.calls
            if urlsplit(call["url"]).path == "/rest/user/reset-password"
        ]
        self.assertEqual(len(reset_bodies), 2)
        for body in reset_bodies:
            self.assertEqual(set(body), {"email", "answer", "new", "repeat"})
            self.assertTrue(body["new"])
            self.assertEqual(body["new"], body["repeat"])
        answers = {body["email"]: body["answer"] for body in reset_bodies}
        self.assertEqual(answers["bender@juice-sh.op"], "Stop'n'Drop")

        _, fake_inj, _ = self._esegui_gruppo("injection")
        queries = [
            parse_qs(urlsplit(call["url"]).query)["q"][0]
            for call in fake_inj.calls
            if urlsplit(call["url"]).path == "/rest/products/search"
        ]
        self.assertTrue(any(
            "SELECT id, email, password, '4', '5', '6', '7', '8', '9', '10' FROM Users--" in q
            for q in queries
        ))
        self.assertTrue(any(
            "SELECT sql, '2', '3', '4', '5', '6', '7', '8', '9', '10' FROM sqlite_master--" in q
            for q in queries
        ))

    def test_argomenti_gruppo_e_timeout_invalidi(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertNotEqual(challenges.main([]), 0)
            self.assertNotEqual(
                challenges.main([self.TARGET, self.IP, "sconosciuto"]), 0,
            )
        self.assertIn("Uso:", stderr.getvalue())
        self.assertIn("gruppo sconosciuto", stderr.getvalue())

        code, fake, message = self._esegui_gruppo("config", timeout=None)
        self.assertNotEqual(code, 0)
        self.assertIn("CHALLENGE_TIMEOUT_SEC", message)
        self.assertEqual(fake.calls, [])

        code, fake, message = self._esegui_gruppo("config", timeout="non-un-numero")
        self.assertNotEqual(code, 0)
        self.assertIn("CHALLENGE_TIMEOUT_SEC", message)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
