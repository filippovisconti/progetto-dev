#!/usr/bin/env python3
"""Verifica della pipeline del dataset.

Usa fixture sintetiche in directory temporanee per verificare sanificazione,
normalizzazione, filtri, ordinamento e finestre. Un ultimo test usa gli
artefatti reali se presenti, altrimenti viene saltato.
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.esperimento.dataset import (
    FEATURE_FIELDS,
    build_windows,
    lista_run,
    load_config,
    load_events,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
START_UTC = "2026-12-19T10:00:00Z"


def make_line(
    timestamp: str,
    request_id: str,
    *,
    ip: str = "10.1.0.1",
    uri: str = "/api/Users",
    body: str = '{"x":"1"}',
) -> str:
    """Costruisce una riga JSONL con i campi del log Nginx."""
    entry: dict[str, Any] = {
        "timestamp": timestamp,
        "ip": ip,
        "method": "POST",
        "uri": uri,
        "status": 200,
        "bytes_sent": 100,
        "user_agent": "curl/8.0",
        "request_time": 0.01,
        "request_id": request_id,
        "body": body,
    }
    return json.dumps(entry, ensure_ascii=False)


class DatasetTest(unittest.TestCase):
    """Verifica la pipeline su un log sintetico e, se disponibile, su quello reale."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        (self.root / "config").mkdir()
        shutil.copy(
            REPO_ROOT / "config" / "config.env",
            self.root / "config" / "config.env",
        )
        shutil.copy(
            REPO_ROOT / "config" / "config.esperimento.env",
            self.root / "config" / "config.esperimento.env",
        )
        (self.root / "results" / "run_train.json").write_text(
            json.dumps({"run": "train", "profile": "dev", "start_run_utc": START_UTC}),
            encoding="utf-8",
        )
        # Nginx scrive \xNN come backslash singolo grezzo nel JSONL: va inserito
        # dopo json.dumps, altrimenti verrebbe doppiamente escapato e non andrebbe
        # sanificato (il regex esclude i backslash già escapati).
        hex_body = '{"x":"aPLACEHOLDERb"}'
        lines = [
            make_line("2026-12-19T10:00:05+00:00", "warm"),
            make_line("2026-12-19T10:00:11Z", "late", uri="/api/Users?q=a%2fb"),
            make_line(
                "2026-12-19T10:00:12Z",
                "dup",
                ip="::ffff:10.0.0.9",
                uri="/x%252fy",
                body=hex_body,
            ),
            make_line("2026-12-19T10:00:12Z", "z"),
            make_line("2026-12-19T10:00:12Z", "a"),
            make_line(
                "2026-12-19T10:00:12Z",
                "dup",
                ip="::ffff:10.0.0.9",
                uri="/x%252fy",
                body=hex_body,
            ),
            make_line("2026-12-19T10:01:15Z", "w1"),
            make_line("2026-12-19T10:02:20Z", "w2"),
            "{riga non valida",
        ]
        (self.root / "data" / "train_nginx.log").write_text(
            ("\n".join(lines) + "\n").replace("PLACEHOLDER", r"\xff"),
            encoding="utf-8",
        )

    def _load(self, run: str = "train") -> tuple[Any, str]:
        """Carica la run catturando stderr, dove finiscono i contatori."""
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = load_events(run, root=self.root)
        return result, stderr.getvalue()

    def _by_id(self, result: Any, request_id: str) -> dict[str, Any]:
        found = [event for event in result.events if event["request_id"] == request_id]
        self.assertEqual(len(found), 1, f"request_id {request_id!r} atteso una sola volta")
        return found[0]

    def test_sanitizzazione_hex_e_coppie_body(self) -> None:
        result, _ = self._load()
        event = self._by_id(result, "dup")
        self.assertIn("aÿb", event["body"])
        self.assertEqual(event["body_pairs"], [("x", "aÿb")])

    def test_riga_malformata_contata_non_silenziosa(self) -> None:
        result, stderr = self._load()
        self.assertEqual(result.righe_malformate, 1)
        self.assertIn("riga malformata", stderr)
        self.assertIn("righe_malformate=1", stderr)

    def test_timestamp_con_z_utc(self) -> None:
        result, _ = self._load()
        event = self._by_id(result, "late")
        self.assertEqual(
            event["timestamp_utc"], datetime(2026, 12, 19, 10, 0, 11, tzinfo=UTC)
        )
        self.assertEqual(event["timestamp_utc"].utcoffset(), timedelta(0))

    def test_ip_ipv4_mapped_normalizzato(self) -> None:
        result, _ = self._load()
        self.assertEqual(self._by_id(result, "dup")["ip"], "10.0.0.9")

    def test_dedup_request_id(self) -> None:
        result, _ = self._load()
        ids = [event["request_id"] for event in result.events]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids.count("dup"), 1)

    def test_warmup(self) -> None:
        result, _ = self._load()
        ids = [event["request_id"] for event in result.events]
        self.assertNotIn("warm", ids)
        warmup = load_config(self.root / "config" / "config.env")["WARMUP_DURATION_DEV"]
        seconds = int(warmup.rstrip("smh"))
        cutoff = datetime(2026, 12, 19, 10, 0, seconds, tzinfo=UTC)
        self.assertTrue(all(event["timestamp_utc"] >= cutoff for event in result.events))

    def test_ordinamento_deterministico(self) -> None:
        result, _ = self._load()
        ids = [event["request_id"] for event in result.events]
        self.assertEqual(ids, ["late", "a", "dup", "z", "w1", "w2"])

    def test_timestamp_fuori_ordine_avvisa_e_ordina(self) -> None:
        (self.root / "data" / "train_nginx.log").write_text(
            "\n".join(
                [
                    make_line("2026-12-19T10:01:15Z", "primo"),
                    make_line("2026-12-19T10:01:05Z", "secondo"),
                    make_line("2026-12-19T10:01:20Z", "terzo"),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        result, stderr = self._load()
        self.assertEqual(
            [event["request_id"] for event in result.events],
            ["secondo", "primo", "terzo"],
        )
        self.assertEqual(result.righe_malformate, 0)
        self.assertIn("timestamp fuori ordine", stderr)

    def test_timestamp_non_valido_resta_errore(self) -> None:
        (self.root / "data" / "train_nginx.log").write_text(
            make_line("non-un-timestamp", "rotto") + "\n", encoding="utf-8"
        )
        with self.assertRaises(ValueError):
            self._load()

    def test_finestre_da_60s(self) -> None:
        result, _ = self._load()
        window_size = int(load_config(self.root / "config" / "config.env")["WINDOW_SIZE_SEC"])
        self.assertEqual(window_size, 60)
        windows = build_windows(result.events, window_size)
        self.assertEqual(len(windows), 3)
        self.assertEqual(windows[0].start, result.events[0]["timestamp_utc"])
        for window in windows:
            self.assertEqual(window.end - window.start, timedelta(seconds=window_size))
        self.assertEqual(
            sum(len(window.events) for window in windows), len(result.events)
        )
        self.assertEqual(
            [event["request_id"] for window in windows for event in window.events],
            [event["request_id"] for event in result.events],
        )

    def test_feature_fields_escludono_metadati(self) -> None:
        result, _ = self._load()
        for forbidden in ("ip", "user_agent", "request_id", "timestamp_utc"):
            self.assertNotIn(forbidden, FEATURE_FIELDS)
        event = self._by_id(result, "dup")
        for field in FEATURE_FIELDS:
            self.assertIn(field, event, f"campo feature {field!r} assente")

    def test_url_decode_controllato_e_troncamento_body(self) -> None:
        config_path = self.root / "config" / "config.env"
        config = load_config(config_path)
        config["MAX_BODY_LOG_BYTES"] = "16"
        config_path.write_text(
            "\n".join(f"{key}={value}" for key, value in config.items()) + "\n",
            encoding="utf-8",
        )
        (self.root / "data" / "train_nginx.log").write_text(
            make_line(
                "2026-12-19T10:00:12Z",
                "decode",
                uri="/x%252fy?a=1",
                body="0123456789abcdefghijklmnop",
            )
            + "\n",
            encoding="utf-8",
        )
        result, _ = self._load()
        event = self._by_id(result, "decode")
        self.assertEqual(event["path"], "/x/y")
        self.assertEqual(event["percent_encoded_bytes"], 2)
        self.assertTrue(event["body_truncated"])
        self.assertEqual(len(event["body"].encode("utf-8")), 16)

    def test_pattern_run_test_cal_e_train(self) -> None:
        config = load_config(self.root / "config" / "config.env")
        self.assertEqual(lista_run(config, "RUNS_TRAIN"), ["train"])
        self.assertEqual(lista_run(config, "RUNS_CAL"), ["cal"])
        self.assertEqual(lista_run(config, "RUNS_TEST"), ["test"])
        warmup = config["WARMUP_DURATION_DEV"]
        cutoff = datetime(2026, 12, 19, 10, 0, int(warmup.rstrip("smh")), tzinfo=UTC)
        for run in ("test", "cal"):
            (self.root / "results" / f"run_{run}.json").write_text(
                json.dumps(
                    {"run": run, "profile": "dev", "start_run_utc": START_UTC}
                ),
                encoding="utf-8",
            )
            righe = [
                make_line("2026-12-19T10:00:05Z", f"{run}-warm"),
                make_line("2026-12-19T10:00:15Z", f"{run}-b"),
                make_line("2026-12-19T10:00:15Z", f"{run}-a"),
                make_line("2026-12-19T10:00:15Z", f"{run}-a"),
            ]
            (self.root / "data" / f"{run}_nginx.log").write_text(
                "\n".join(righe) + "\n", encoding="utf-8"
            )
            result = load_events(run, self.root, config)
            ids = [event["request_id"] for event in result.events]
            self.assertEqual(ids, [f"{run}-a", f"{run}-b"])
            self.assertTrue(
                all(event["timestamp_utc"] >= cutoff for event in result.events)
            )

    def test_artefatti_reali_se_presenti(self) -> None:
        artifacts = (
            REPO_ROOT / "data" / "train_nginx.log",
            REPO_ROOT / "results" / "run_train.json",
            REPO_ROOT / "config" / "config.env",
        )
        if not all(path.is_file() for path in artifacts):
            raise unittest.SkipTest("artefatti delle run assenti: log o manifest mancanti")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = load_events("train")
        self.assertGreater(len(result.events), 0)
        self.assertIn("righe_malformate=", stderr.getvalue())
        window_size = int(load_config(REPO_ROOT / "config" / "config.env")["WINDOW_SIZE_SEC"])
        windows = build_windows(result.events, window_size)
        self.assertGreater(len(windows), 0)
        self.assertEqual(sum(len(window.events) for window in windows), len(result.events))


if __name__ == "__main__":
    unittest.main()
