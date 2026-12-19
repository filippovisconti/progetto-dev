#!/usr/bin/env python3
"""Controllo di uscita della Fase 2 (PLAN.md sez. 5): manifest, log e distribuzione delle run.

Valida i prodotti delle tre run `train`, `val`, `test` generati da
`scripts/01_genera_traffico.sh`: `results/run_<run>.json` e `data/<run>_nginx.log`.

Eseguibile con:
    python3 -m unittest tests/test_fase2_traffico.py
    python3 -m unittest discover -s tests

Se nessun artefatto è presente il test viene saltato (Fase 2 non ancora eseguita);
se ne manca solo una parte fallisce elencando i file assenti, perché la fase non è completa.
"""

from __future__ import annotations

import json
import re
import unittest
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

RUNS = ("train", "val", "test")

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

# Stessa sanificazione di scripts/verifica_t14.py (e prevista in T4.2): Nginx può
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
    """Carica le coppie KEY=VALUE da config.env ignorando commenti e righe vuote."""
    if not config_path.is_file():
        raise FileNotFoundError(f"File di configurazione non trovato: {config_path}")
    config: dict[str, str] = {}
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        config[key.strip()] = value.strip()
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


def ip_pool(prefix: str, start: int, end: int) -> set[str]:
    """Costruisce il pool di IP simulati PREFIX.START..END."""
    return {f"{prefix}.{octet}" for octet in range(start, end + 1)}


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


class Fase2TrafficoTest(unittest.TestCase):
    """Verifica i prodotti delle run train/val/test della Fase 2."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parent.parent
        cls.config = load_config(cls.root / "config.env")
        cls.results_dir = cls.root / cls.config["RESULTS_DIR"]
        cls.data_dir = cls.root / cls.config["DATA_DIR"]

        cls.manifests: dict[str, dict[str, Any]] = {}
        cls.manifest_errors: dict[str, str] = {}
        cls.entries: dict[str, list[dict[str, Any]]] = {}
        cls.invalid_lines: dict[str, list[tuple[int, str]]] = {}
        cls.missing_runs: dict[str, list[str]] = {}

        artifacts = {
            run: (
                cls.results_dir / f"run_{run}.json",
                cls.data_dir / f"{cls.config[f'{run.upper()}_LOG_FILE']}",
            )
            for run in RUNS
        }
        all_missing = all(not any(path.is_file() for path in paths) for paths in artifacts.values())
        if all_missing:
            raise unittest.SkipTest(
                "artefatti Fase 2 assenti: esegui prima scripts/01_genera_traffico.sh train|val|test"
            )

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

        cls.locust_ips = ip_pool(
            cls.config["LOCUST_IP_PREFIX"],
            int(cls.config["LOCUST_IP_START"]),
            int(cls.config["LOCUST_IP_END"]),
        )
        cls.attacker_ips = ip_pool(
            cls.config["ATTACKER_IP_PREFIX"],
            int(cls.config["ATTACKER_IP_START"]),
            int(cls.config["ATTACKER_IP_END"]),
        )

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
                expected = parse_timespan_seconds(self.config[f"RUN_DURATION_{profile.upper()}"])
                actual = (planned_end - start).total_seconds()
                self.assertAlmostEqual(
                    actual,
                    expected,
                    delta=DURATION_TOLERANCE_SEC,
                    msg=(
                        f"run {run}: planned_end - start = {actual:.0f}s, "
                        f"atteso {expected}s da RUN_DURATION_{profile.upper()}"
                    ),
                )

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
                # La run di test in Fase 3 ospiterà anche la campagna attacker (D21).
                allowed = self.locust_ips | (self.attacker_ips if run == "test" else set())
                unexpected = sorted(
                    {entry.get("ip") for entry in entries if entry.get("ip") not in allowed}
                )
                self.assertFalse(
                    unexpected,
                    f"run {run}: IP fuori dai pool ammessi {unexpected[:5]}",
                )
                distinct_locust = {entry.get("ip") for entry in entries} & self.locust_ips
                self.assertGreaterEqual(
                    len(distinct_locust),
                    MIN_DISTINCT_LOCUST_IPS,
                    f"run {run}: solo {len(distinct_locust)} IP distinti dal pool Locust",
                )

    # --- Distribuzione dei profili ------------------------------------------

    def test_distribuzione_profili(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                manifest = self._manifest(run)
                entries = [entry for entry in self._entries(run) if entry.get("ip") in self.locust_ips]
                profile = manifest["profile"]
                warmup = parse_timespan_seconds(self.config[f"WARMUP_DURATION_{profile.upper()}"])
                start = self._utc(manifest["start_run_utc"], f"run {run}: start_run_utc")
                cutoff = start + timedelta(seconds=warmup)
                # Le registrazioni/prime richieste del warmup sono scartate da dataset.py (Fase 4).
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
                entries = [entry for entry in self._entries(run) if entry.get("ip") in self.locust_ips]
                requests = [
                    (str(entry.get("method", "")).upper(), str(entry.get("uri", "")), int(entry.get("status", 0)))
                    for entry in entries
                ]
                # Le firme includono il warmup: registrazione e login avvengono lì (T2.1).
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
