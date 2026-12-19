#!/usr/bin/env python3
"""Controllo di uscita della Fase 3 (PLAN.md sez. 5): registro e categorie OWASP.

Verifica `data/<ATTACK_LOG_FILE>` prodotto dalla campagna e `results/run_test.json`
della run di test: colonne esatte, timestamp UTC, IP del pool attacker, finestre
temporali e categorie OWASP Top 10:2025 ammesse. Se gli artefatti non ci sono,
i test vengono saltati con un messaggio esplicito.
"""

from __future__ import annotations

import csv
import json
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tests.test_fase2_traffico import ip_pool, load_config, parse_utc

# Colonne esatte del registro, nell'ordine fissato da T3.3.
CSV_COLUMNS = [
    "inizio_utc",
    "fine_utc",
    "ip_attaccante",
    "strumento",
    "tipo_attacco",
    "categoria_owasp",
    "bersaglio",
]

# Categorie OWASP Top 10:2025 verificate in T3.4: SQL injection (anche UNION),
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


class Fase3AttacchiTest(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
