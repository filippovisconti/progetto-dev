#!/usr/bin/env python3
"""Controlli della CLI di spiegazione su richiesta di un singolo allarme."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from src.esperimento.dataset import load_config
from src.esperimento.rilevatori.comuni import Allarme
from src.esperimento.valutazione.spiega import (
    _parse_args,
    carica_allarmi,
    esegui,
    formatta_allarme,
    formatta_elenco,
    seleziona_per_indice,
    seleziona_per_request_id,
)

ROOT = Path(__file__).resolve().parent.parent
START_UTC = "2026-12-19T10:00:00Z"
END_UTC = "2026-12-19T11:00:00Z"


def make_line(timestamp: str, request_id: str, uri: str) -> str:
    return json.dumps(
        {
            "timestamp": timestamp,
            "ip": "10.1.0.1",
            "method": "GET",
            "uri": uri,
            "status": 200,
            "bytes_sent": 100,
            "user_agent": "curl/8.0",
            "request_time": 0.01,
            "request_id": request_id,
            "body": "",
        },
        ensure_ascii=False,
    )


class SpiegaCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        self.config = load_config(ROOT / "config" / "config.env")
        self.config.update(
            {
                "DATA_DIR": str(self.root / "data"),
                "RESULTS_DIR": str(self.root / "results"),
                "RUNS_TRAIN": "train",
                "RUNS_VAL": "val",
                "RUNS_TEST": "test1",
            }
        )
        for run in ("train", "val", "test1"):
            (self.root / "results" / f"run_{run}.json").write_text(
                json.dumps(
                    {
                        "run": run,
                        "profile": "dev",
                        "start_run_utc": START_UTC,
                        "end_run_utc": END_UTC,
                    }
                ),
                encoding="utf-8",
            )
        (self.root / "data" / "train_nginx.log").write_text(
            "\n".join(make_line("2026-12-19T10:01:00Z", f"tr-{i}", "/api/Users") for i in range(3))
            + "\n",
            encoding="utf-8",
        )
        (self.root / "data" / "val_nginx.log").write_text(
            make_line("2026-12-19T10:01:00Z", "val-1", "/api/Users") + "\n",
            encoding="utf-8",
        )
        self.test_events = [
            make_line("2026-12-19T10:01:00Z", "normal-1", "/api/Users"),
            make_line("2026-12-19T10:02:00Z", "att-a", "/api/Users/aaaa"),
            make_line("2026-12-19T10:03:00Z", "att-b", "/api/Users/bbbbbbbb"),
        ]
        (self.root / "data" / "test1_nginx.log").write_text(
            "\n".join(self.test_events) + "\n", encoding="utf-8"
        )

    def _esegui(self, argv: list[str]) -> str:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            return esegui(_parse_args(argv), self.config, self.root)

    def test_elenco_e_indice_arbitrario_non_negli_esempi(self) -> None:
        elenco = self._esegui(
            ["--run", "test1", "--rilevatore", "01_base", "--elenco"]
        )
        righe = elenco.splitlines()
        self.assertEqual(righe[0], "Run: test1 — rilevatore: 01_base — allarmi: 2")
        self.assertIn("1. ", righe[1])
        self.assertIn("att-a", righe[1])
        self.assertIn("2. ", righe[2])
        self.assertIn("att-b", righe[2])

        # L'allarme 2 non è tra gli esempi (che riguardano solo attacchi noti):
        # la CLI lo ricalcola e lo spiega lo stesso per indice.
        testo = self._esegui(
            ["--run", "test1", "--rilevatore", "01_base", "--indice", "2"]
        )
        self.assertIn("Allarme: 2/2", testo)
        self.assertIn("Timestamp UTC: 2026-12-19T10:03:00+00:00", testo)
        self.assertIn("IP: 10.1.0.1", testo)
        self.assertIn("GET /api/Users/bbbbbbbb", testo)
        self.assertIn("Segnale dominante: ", testo)
        self.assertIn("Valori normali/soglia: ", testo)
        self.assertIn("soglia", testo)
        self.assertIn("Spiegazione: Il rilevatore 01_base ha segnalato la richiesta", testo)
        self.assertNotIn("/api/Users/aaaa", testo)

    def test_request_id_coincide_con_indice_e_selezione_stretta(self) -> None:
        per_indice = self._esegui(
            ["--run", "test1", "--rilevatore", "01_base", "--indice", "1"]
        )
        per_id = self._esegui(
            [
                "--run",
                "test1",
                "--rilevatore",
                "01_base",
                "--request-id",
                "att-a",
            ]
        )
        self.assertEqual(per_indice, per_id)

        allarmi, _ = carica_allarmi("test1", "01_base", self.config, self.root)
        with self.assertRaisesRegex(ValueError, "fuori dall'intervallo 1..2"):
            seleziona_per_indice(allarmi, 3)
        with self.assertRaisesRegex(ValueError, "nessun allarme"):
            seleziona_per_request_id(allarmi, "assente")
        with self.assertRaisesRegex(ValueError, "ambiguo"):
            seleziona_per_request_id(allarmi + allarmi[:1], "att-a")

    def test_val_multiple_sommate_e_senza_registro_attacchi(self) -> None:
        (self.root / "results" / "run_val2.json").write_text(
            json.dumps(
                {
                    "run": "val2",
                    "profile": "dev",
                    "start_run_utc": START_UTC,
                    "end_run_utc": END_UTC,
                }
            ),
            encoding="utf-8",
        )
        (self.root / "data" / "val2_nginx.log").write_text(
            make_line("2026-12-19T10:02:00Z", "val2-1", "/api/Users") + "\n"
            + make_line("2026-12-19T10:03:00Z", "val2-2", "/api/Users") + "\n",
            encoding="utf-8",
        )
        self.config["RUNS_VAL"] = "val,val2"
        self.assertFalse(
            (self.root / "data" / "registro_attacchi_val.csv").exists()
        )
        self.assertFalse(
            (self.root / "data" / "registro_attacchi_val2.csv").exists()
        )

        from src.esperimento.valutazione import esecuzione, spiega

        train, val, contesto = esecuzione.prepara_train_val(
            self.config, self.root
        )
        self.assertEqual(len(train), 3)
        self.assertEqual(len(val), 3)
        self.assertEqual(contesto.run, "val,val2")
        self.assertAlmostEqual(
            contesto.ore,
            2.0 * (timedelta(hours=1) - timedelta(seconds=10)).total_seconds()
            / 3600.0,
        )
        self.assertIs(spiega.prepara_train_val, esecuzione.prepara_train_val)
        self.assertIs(
            spiega.prepara_rilevatore, esecuzione.prepara_rilevatore
        )

    def test_non_legge_registro_attacchi(self) -> None:
        def vieta(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("il registro attacchi non va letto per spiegare")

        with patch(
            "src.esperimento.valutazione.caricamento.carica_registro_attacchi",
            side_effect=vieta,
        ):
            testo = self._esegui(
                ["--run", "test1", "--rilevatore", "01_base", "--indice", "1"]
            )
        self.assertIn("Spiegazione: ", testo)

    def test_finestra_mostrata_per_rilevatore_a_finestra(self) -> None:
        inizio = datetime(2026, 12, 19, 10, 0, tzinfo=UTC)
        fine = datetime(2026, 12, 19, 10, 5, tzinfo=UTC)
        allarme = Allarme(
            tentativo="03_hybrid",
            granularita="finestra",
            timestamp_utc=inizio,
            ip="10.1.0.1",
            request_id="",
            score=12.0,
            features={"componente": "rate", "score_rate": 12.0},
            valori_normali={"soglia_rate": 3.0, "soglia": 3.0},
            finestra_start=inizio,
            finestra_end=fine,
        )
        uri = ["/api/Users", "/api/Users/a", "/api/Users/b", "/api/Users/c"]
        eventi = [
            {
                "timestamp_utc": inizio + timedelta(minutes=posizione),
                "ip": "10.1.0.1",
                "method": "GET",
                "raw_uri": percorso,
                "request_id": f"r-{posizione}",
            }
            for posizione, percorso in enumerate(uri, start=1)
        ]
        elenco = formatta_elenco("test1", "03_hybrid", [allarme])
        self.assertIn("finestra ", elenco)
        testo = formatta_allarme("test1", allarme, eventi, 1, 1)
        self.assertIn("Richiesta: GET /api/Users, GET /api/Users/a, GET /api/Users/b", testo)
        self.assertIn("e altre 1 richieste", testo)
        self.assertIn("Spiegazione: Il rilevatore 03_hybrid ha segnalato la finestra", testo)


if __name__ == "__main__":
    unittest.main()
