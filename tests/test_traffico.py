#!/usr/bin/env python3
"""Controllo di uscita del traffico generato: manifest, log e distribuzione delle run.

Valida i prodotti delle run `train`, `cal` e `test` generate da
`scripts/01_genera_traffico.sh`: `results/run_<run>.json` e
`data/<run>_nginx.log`, più i registri attacchi/richieste della run `test`.
Il pool IP resta nel volume
`locust_results` (D26): qui si verifica che ogni IP del log stia in
`IP_POOL_CIDR` e che il traffico normale non porti l'UA d'attacco (D27).

Eseguibile con:
    python3 -m unittest tests/test_traffico.py
    python3 -m unittest discover -s tests

Se gli artefatti della run `test` non sono ancora presenti il test viene saltato;
se ne manca solo una parte fallisce elencando i file assenti, perché la generazione non è completa.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import unittest
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

RUNS = ("train", "cal", "test")
RUNS_SENZA_ATTACCHI = ("train", "cal")
RUN_TEST = "test"

REQUIRED_ATTACK_FIELDS = {
    "id_episodio",
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
    "famiglia",
    "difficolta",
    "user_agent",
}

REQUIRED_REQUEST_FIELDS = {"timestamp_utc", "ip", "metodo", "path", "user_agent"}

# Campi scritti da nginx/log_format.conf: ogni riga del log deve averli tutti.
REQUIRED_LOG_FIELDS = {
    "timestamp",
    "ip",
    "method",
    "uri",
    "status",
    "bytes_sent",
    "user_agent",
    "request_time",
    "request_id",
    "body",
}

# Stessa sanificazione di src/admin/strumenti/verifica_log.py: Nginx può
# emettere escape non JSON come \xNN dentro $request_body/uri.
HEX_ESCAPE_RE = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")

# Soglie volutamente larghe rispetto ai pesi Locust (5/3/2, quasi tutte GET):
# intercettano un profilo rotto senza fissare quote esatte, che dipendono dal caso.
GET_MIN_SHARE = 0.50
POST_MIN_SHARE = 0.02
POST_MAX_SHARE = 0.40
STATUS_2XX_MIN_SHARE = 0.70
STATUS_4XX_MIN_SHARE = 0.02  # i 404/ricerche del profilo Distratto
STATUS_4XX_MAX_SHARE = 0.30
# Il traffico normale non dovrebbe produrre 5xx: tolleriamo solo una quota sporadica.
STATUS_5XX_MAX_SHARE = 0.01
# Con un solo IP distinto il pool o X-Forwarded-For non funzionerebbero.
MIN_DISTINCT_LOCUST_IPS = 2
# Tolleranza sul confronto durata manifest vs config (arrotondamenti ISO).
DURATION_TOLERANCE_SEC = 1

_TIMESPAN_RE = re.compile(r"([1-9][0-9]*)([smh])")


def load_config(config_path: Path) -> dict[str, str]:
    """Carica KEY=VALUE da config_path e dal sibling config.esperimento.env, se esiste.

    Le chiavi del file indicato prevalgono in caso di conflitto.
    """
    if not config_path.is_file():
        raise FileNotFoundError(f"File di configurazione non trovato: {config_path}")
    paths = [config_path]
    esperimento = config_path.with_name("config.esperimento.env")
    if esperimento.is_file():
        paths.append(esperimento)
    config: dict[str, str] = {}
    for path in paths:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if path == config_path or key not in config:
                config[key] = value.strip()
    return config


def parse_timespan_seconds(raw: str) -> int:
    """Converte durate tipo 60s/2m/1h in secondi (stesso formato di 01_genera_traffico.sh)."""
    match = _TIMESPAN_RE.fullmatch(str(raw).strip())
    if match is None:
        raise ValueError(f"durata non valida: {raw!r} (attesi es. 60s, 2m, 1h)")
    return int(match.group(1)) * {"s": 1, "m": 60, "h": 3600}[match.group(2)]


def parse_utc(raw: Any) -> datetime:
    """Interpreta un timestamp ISO e verifica che sia in UTC."""
    text = str(raw).replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"timestamp non UTC: {raw!r}")
    return parsed


def pattern_file(pattern: str, run: str) -> str:
    """Sostituisce <run> nel pattern di config.env."""
    return str(pattern).replace("<run>", run)


def duration_key(run: str, profile: str) -> str:
    """Chiave config.env della durata attesa per una run."""
    if profile == "dev":
        return "RUN_DURATION_DEV"
    return f"RUN_DURATION_{run.upper()}"


def load_log(path: Path) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    """Legge un log JSONL sanificando gli escape esadecimali; restituisce righe valide e invalide."""
    entries: list[dict[str, Any]] = []
    invalid: list[tuple[int, str]] = []
    with path.open(encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(HEX_ESCAPE_RE.sub(r"\\u00\1", line)))
            except json.JSONDecodeError as exc:
                invalid.append((lineno, str(exc)))
    return entries, invalid


class TrafficoTest(unittest.TestCase):
    """Verifica i prodotti delle run train/cal/test."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parent.parent
        cls.config = load_config(cls.root / "config" / "config.env")
        cls.results_dir = cls.root / cls.config["RESULTS_DIR"]
        cls.data_dir = cls.root / cls.config["DATA_DIR"]

        cls.manifests: dict[str, dict[str, Any]] = {}
        cls.manifest_errors: dict[str, str] = {}
        cls.entries: dict[str, list[dict[str, Any]]] = {}
        cls.invalid_lines: dict[str, list[tuple[int, str]]] = {}
        cls.missing_runs: dict[str, list[str]] = {}

        artifacts = {
            run: (
                cls.results_dir / pattern_file(cls.config["MANIFEST_FILE_PATTERN"], run),
                cls.data_dir / pattern_file(cls.config["LOG_FILE_PATTERN"], run),
            )
            for run in RUNS
        }
        test_manifest, _ = artifacts[RUN_TEST]
        if not test_manifest.is_file():
            raise unittest.SkipTest(
                "artefatti della run test assenti: "
                "esegui prima scripts/01_genera_traffico.sh test"
            )

        cls.network = ipaddress.ip_network(cls.config["IP_POOL_CIDR"], strict=False)

        for run, (manifest_path, log_path) in artifacts.items():
            missing = [str(path.relative_to(cls.root)) for path in (manifest_path, log_path) if not path.is_file()]
            if missing:
                cls.missing_runs[run] = missing
                continue
            try:
                cls.manifests[run] = json.loads(manifest_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                cls.manifest_errors[run] = f"JSON non valido in {manifest_path.name}: {exc}"
            cls.entries[run], cls.invalid_lines[run] = load_log(log_path)

    # --- Helper che falliscono con messaggi chiari ---------------------------

    def _manifest(self, run: str) -> dict[str, Any]:
        if run in self.missing_runs:
            self.fail(
                f"run {run}: artefatti mancanti {self.missing_runs[run]} "
                f"(esegui scripts/01_genera_traffico.sh {run})"
            )
        if run in self.manifest_errors:
            self.fail(f"run {run}: {self.manifest_errors[run]}")
        return self.manifests[run]

    def _entries(self, run: str) -> list[dict[str, Any]]:
        if run in self.missing_runs:
            self.fail(
                f"run {run}: artefatti mancanti {self.missing_runs[run]} "
                f"(esegui scripts/01_genera_traffico.sh {run})"
            )
        if run in self.manifest_errors:
            self.fail(f"run {run}: {self.manifest_errors[run]}")
        return self.entries[run]

    def _normal_entries(self, run: str) -> list[dict[str, Any]]:
        # D27: gli episodi d'attacco portano l'UA dedicato; la storia benigna no.
        return [
            entry
            for entry in self._entries(run)
            if not str(entry.get("user_agent", "")).startswith("cyberai-attack/")
        ]

    def _utc(self, raw: Any, context: str) -> datetime:
        try:
            return parse_utc(raw)
        except (TypeError, ValueError) as exc:
            self.fail(f"{context}: timestamp non valido ({exc})")

    # --- Manifest ------------------------------------------------------------

    def test_manifest(self) -> None:
        required = {
            "run",
            "profile",
            "seed",
            "users",
            "start_run_utc",
            "planned_end_utc",
            "end_run_utc",
        }
        for run in RUNS:
            with self.subTest(run=run):
                manifest = self._manifest(run)
                missing = sorted(required - set(manifest))
                self.assertFalse(missing, f"manifest run_{run}.json: campi mancanti {missing}")
                self.assertEqual(manifest["run"], run, f"manifest run_{run}.json: campo run errato")
                profile = manifest["profile"]
                self.assertIn(
                    profile, ("prod", "dev"), f"manifest run_{run}.json: profilo {profile!r} non valido"
                )
                self.assertEqual(
                    manifest["seed"],
                    int(self.config[f"SEED_{run.upper()}"]),
                    f"manifest run_{run}.json: seed diverso da SEED_{run.upper()}",
                )
                self.assertEqual(
                    manifest["users"],
                    int(self.config[f"LOCUST_USERS_{profile.upper()}"]),
                    f"manifest run_{run}.json: utenti diversi da LOCUST_USERS_{profile.upper()}",
                )
                start = self._utc(manifest["start_run_utc"], f"run {run}: start_run_utc")
                planned_end = self._utc(manifest["planned_end_utc"], f"run {run}: planned_end_utc")
                end = self._utc(manifest["end_run_utc"], f"run {run}: end_run_utc")
                self.assertLessEqual(
                    start, end, f"run {run}: start_run_utc ({start}) successivo a end_run_utc ({end})"
                )
                expected = parse_timespan_seconds(self.config[duration_key(run, profile)])
                actual = (planned_end - start).total_seconds()
                self.assertAlmostEqual(
                    actual,
                    expected,
                    delta=DURATION_TOLERANCE_SEC,
                    msg=(
                        f"run {run}: planned_end - start = {actual:.0f}s, "
                        f"atteso {expected}s da {duration_key(run, profile)}"
                    ),
                )

    # --- Campagna e registri -------------------------------------------------

    def _registro_path(self, key: str, run: str) -> Path:
        return self.data_dir / pattern_file(self.config[key], run)

    def _read_csv(self, path: Path, required: set[str]) -> list[dict[str, str]]:
        if not path.is_file():
            self.fail(f"registro mancante: {path.relative_to(self.root)}")
        with path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            mancanti = sorted(required - set(reader.fieldnames or ()))
            self.assertFalse(mancanti, f"{path.name}: colonne mancanti {mancanti}")
            return list(reader)

    def test_run_senza_attacchi(self) -> None:
        for run in RUNS_SENZA_ATTACCHI:
            with self.subTest(run=run):
                for key in ("ATTACK_LOG_PATTERN", "REQUEST_LOG_PATTERN"):
                    path = self._registro_path(key, run)
                    self.assertFalse(
                        path.exists(),
                        f"run {run} senza campagna ma esiste {path.relative_to(self.root)}",
                    )
                with_attack_ua = [
                    entry
                    for entry in self._entries(run)
                    if str(entry.get("user_agent", "")).startswith("cyberai-attack/")
                ]
                self.assertFalse(
                    with_attack_ua,
                    f"run {run}: {len(with_attack_ua)} richieste con UA d'attacco",
                )

    def test_registro_attacchi_test(self) -> None:
        manifest = self._manifest(RUN_TEST)
        righe = self._read_csv(
            self._registro_path("ATTACK_LOG_PATTERN", RUN_TEST), REQUIRED_ATTACK_FIELDS
        )
        self.assertTrue(righe, f"registro_attacchi_{RUN_TEST}.csv vuoto")
        ids = [riga["id_episodio"] for riga in righe]
        self.assertEqual(len(ids), len(set(ids)), "id_episodio duplicati nel registro attacchi")
        for riga in righe:
            self.assertEqual(
                riga["user_agent"],
                f"cyberai-attack/{RUN_TEST}/{riga['id_episodio']}",
                f"episodio {riga['id_episodio']}: user_agent non coerente",
            )
            self._utc(riga["inizio_utc"], f"episodio {riga['id_episodio']}: inizio_utc")
            self._utc(riga["fine_utc"], f"episodio {riga['id_episodio']}: fine_utc")
        if manifest["profile"] != "prod":
            return
        # La modalità completa prevede 72 episodi gobuster e 24 challenge.
        gobuster = [riga for riga in righe if riga["strumento"] == "gobuster"]
        challenge = [riga for riga in righe if riga["strumento"] == "challenges"]
        self.assertEqual(
            len(gobuster),
            int(self.config["GENERALIZZAZIONE_EPISODI"]),
            "episodi gobuster diversi da GENERALIZZAZIONE_EPISODI",
        )
        self.assertEqual(len(challenge), 24, "episodi challenge diversi da 24")

    def test_registro_richieste_test(self) -> None:
        attacchi = self._read_csv(
            self._registro_path("ATTACK_LOG_PATTERN", RUN_TEST), REQUIRED_ATTACK_FIELDS
        )
        user_agent_attesi = {
            f"cyberai-attack/{RUN_TEST}/{riga['id_episodio']}" for riga in attacchi
        }
        richieste = self._read_csv(
            self._registro_path("REQUEST_LOG_PATTERN", RUN_TEST), REQUIRED_REQUEST_FIELDS
        )
        self.assertTrue(richieste, f"registro_richieste_{RUN_TEST}.csv vuoto")
        for numero, riga in enumerate(richieste, start=2):
            contesto = f"registro_richieste_{RUN_TEST}.csv riga {numero}"
            self.assertIn(riga["user_agent"], user_agent_attesi, f"{contesto}: UA senza episodio")
            self.assertIn(
                ipaddress.ip_address(riga["ip"]),
                self.network,
                f"{contesto}: IP {riga['ip']} fuori da IP_POOL_CIDR",
            )
            self._utc(riga["timestamp_utc"], f"{contesto}: timestamp_utc")

    # --- Log Nginx -----------------------------------------------------------

    def test_log_righe_json(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                entries = self._entries(run)
                invalid = self.invalid_lines.get(run, [])
                self.assertFalse(
                    invalid,
                    f"run {run}: {len(invalid)} righe JSON non valide, prime: {invalid[:3]}",
                )
                self.assertTrue(entries, f"run {run}: log Nginx vuoto")

                missing_fields: Counter[str] = Counter()
                bad_timestamps: list[str] = []
                for entry in entries:
                    if not isinstance(entry, dict):
                        bad_timestamps.append(f"riga non oggetto: {type(entry).__name__}")
                        continue
                    missing_fields.update(REQUIRED_LOG_FIELDS - set(entry))
                    try:
                        parse_utc(entry.get("timestamp"))
                    except (TypeError, ValueError):
                        if len(bad_timestamps) < 3:
                            bad_timestamps.append(str(entry.get("timestamp")))
                self.assertFalse(
                    missing_fields,
                    f"run {run}: campi mancanti nel log {dict(missing_fields)}",
                )
                self.assertFalse(
                    bad_timestamps,
                    f"run {run}: timestamp non UTC o non validi, esempi {bad_timestamps}",
                )

    # --- Pool IP -------------------------------------------------------------

    def test_ip_nel_pool(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                entries = self._entries(run)
                invalid: list[Any] = []
                for entry in entries:
                    raw = entry.get("ip")
                    try:
                        if ipaddress.ip_address(str(raw)) not in self.network:
                            invalid.append(raw)
                    except ValueError:
                        invalid.append(raw)
                self.assertFalse(
                    invalid, f"run {run}: IP fuori da IP_POOL_CIDR {invalid[:5]}"
                )
                distinct_normal = {
                    entry.get("ip") for entry in self._normal_entries(run)
                }
                self.assertGreaterEqual(
                    len(distinct_normal),
                    MIN_DISTINCT_LOCUST_IPS,
                    f"run {run}: solo {len(distinct_normal)} IP distinti nel traffico normale",
                )

    # --- Distribuzione dei profili ------------------------------------------

    def test_distribuzione_profili(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                manifest = self._manifest(run)
                entries = self._normal_entries(run)
                profile = manifest["profile"]
                warmup = parse_timespan_seconds(self.config[f"WARMUP_DURATION_{profile.upper()}"])
                start = self._utc(manifest["start_run_utc"], f"run {run}: start_run_utc")
                cutoff = start + timedelta(seconds=warmup)
                # Le registrazioni/prime richieste del warmup sono scartate da dataset.py.
                post = [
                    entry
                    for entry in entries
                    if self._utc(entry.get("timestamp"), f"run {run}: timestamp") >= cutoff
                ]
                self.assertTrue(
                    post,
                    f"run {run}: nessuna richiesta dopo il warmup ({cutoff.isoformat()})",
                )

                total = len(post)
                methods = Counter(str(entry.get("method", "")).upper() for entry in post)
                statuses = Counter(int(entry.get("status", 0)) for entry in post)
                get_share = methods["GET"] / total
                post_share = methods["POST"] / total
                share_2xx = sum(count for status, count in statuses.items() if 200 <= status < 300) / total
                share_4xx = sum(count for status, count in statuses.items() if 400 <= status < 500) / total
                share_5xx = sum(count for status, count in statuses.items() if status >= 500) / total

                self.assertGreaterEqual(
                    get_share, GET_MIN_SHARE, f"run {run}: GET {get_share:.1%} < {GET_MIN_SHARE:.0%}"
                )
                self.assertGreaterEqual(
                    post_share, POST_MIN_SHARE, f"run {run}: POST {post_share:.1%} < {POST_MIN_SHARE:.0%}"
                )
                self.assertLessEqual(
                    post_share, POST_MAX_SHARE, f"run {run}: POST {post_share:.1%} > {POST_MAX_SHARE:.0%}"
                )
                self.assertGreaterEqual(
                    share_2xx, STATUS_2XX_MIN_SHARE, f"run {run}: 2xx {share_2xx:.1%} < {STATUS_2XX_MIN_SHARE:.0%}"
                )
                self.assertGreaterEqual(
                    share_4xx, STATUS_4XX_MIN_SHARE, f"run {run}: 4xx {share_4xx:.1%} < {STATUS_4XX_MIN_SHARE:.0%}"
                )
                self.assertLessEqual(
                    share_4xx, STATUS_4XX_MAX_SHARE, f"run {run}: 4xx {share_4xx:.1%} > {STATUS_4XX_MAX_SHARE:.0%}"
                )
                self.assertLessEqual(
                    share_5xx, STATUS_5XX_MAX_SHARE, f"run {run}: 5xx {share_5xx:.1%} > {STATUS_5XX_MAX_SHARE:.0%}"
                )

    def test_firme_profili(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                entries = self._normal_entries(run)
                requests = [
                    (str(entry.get("method", "")).upper(), str(entry.get("uri", "")), int(entry.get("status", 0)))
                    for entry in entries
                ]
                # Le firme includono il warmup: registrazione e login avvengono lì.
                checks = {
                    "GET /api/Products": any(method == "GET" and uri == "/api/Products" for method, uri, _ in requests),
                    "ricerca con query": any(
                        method == "GET"
                        and uri.startswith("/rest/products/search?q=")
                        and uri != "/rest/products/search?q="
                        for method, uri, _ in requests
                    ),
                    "ricerca vuota": any(
                        method == "GET" and uri == "/rest/products/search?q=" for method, uri, _ in requests
                    ),
                    "404 su /api/Products/nonexistent": any(
                        uri.startswith("/api/Products/nonexistent") and status == 404
                        for _, uri, status in requests
                    ),
                    "POST /api/Users": any(method == "POST" and uri == "/api/Users" for method, uri, _ in requests),
                    "POST /rest/user/login": any(
                        method == "POST" and uri == "/rest/user/login" for method, uri, _ in requests
                    ),
                    "POST /api/BasketItems o checkout": any(
                        method == "POST" and (uri == "/api/BasketItems" or "/checkout" in uri)
                        for method, uri, _ in requests
                    ),
                }
                for signature, present in checks.items():
                    self.assertTrue(present, f"run {run}: firma assente nel log: {signature}")


if __name__ == "__main__":
    unittest.main()
