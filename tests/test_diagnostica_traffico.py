from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from src.esperimento.valutazione import diagnostica_traffico as diag
from src.esperimento.valutazione.dati import ContestoRun, RichiestaAttacco

BASE = datetime(2025, 1, 1, tzinfo=UTC)


def _evento(
    secondo: int,
    *,
    ip: str = "10.0.0.1",
    metodo: str = "GET",
    percorso: str = "/login",
    status: int = 200,
    query: list[tuple[str, str]] | None = None,
    user_agent: str = "Mozilla/5.0",
    request_id: str | None = None,
) -> dict:
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondo),
        "ip": ip,
        "method": metodo,
        "path": percorso,
        "status": status,
        "query_pairs": list(query or []),
        "user_agent": user_agent,
        "request_id": request_id or f"req-{secondo}-{ip}",
    }


class TestDiagnosticaTraffico(unittest.TestCase):
    def test_sessioni_gap_soglia_e_mediane(self) -> None:
        eventi = [
            _evento(0, ip="10.0.0.1"),
            _evento(300, ip="10.0.0.1"),
            _evento(601, ip="10.0.0.1"),
            _evento(100, ip="10.0.0.2"),
        ]
        analisi = diag.analizza_eventi(
            eventi, ore=1.0, finestra_sec=60, gap_sec=300, run="train"
        )
        sessioni = analisi["sessioni"]
        self.assertEqual(sessioni["numero"], 3)
        self.assertAlmostEqual(sessioni["sessioni_per_ip_ora"], 1.5)
        self.assertEqual(sessioni["durata_mediana_sec"], 0.0)
        self.assertEqual(sessioni["richieste_median"], 1.0)

    def test_finestre_quantili_e_quote_vuote(self) -> None:
        eventi = [
            _evento(0, ip="10.0.0.1"),
            _evento(30, ip="10.0.0.1"),
            _evento(120, ip="10.0.0.1"),
            _evento(60, ip="10.0.0.2"),
        ]
        finestre = diag.analizza_eventi(
            eventi, ore=1.0, finestra_sec=60, gap_sec=300
        )["finestre"]
        self.assertEqual(finestre["totali"], 6)
        self.assertEqual(finestre["attive"], 3)
        self.assertAlmostEqual(finestre["quota_attive"], 0.5)
        self.assertAlmostEqual(finestre["quota_vuote"], 0.5)
        self.assertEqual(finestre["p50"], 1.0)
        self.assertAlmostEqual(finestre["p90"], 1.8)
        self.assertAlmostEqual(finestre["p99"], 1.98)
        self.assertEqual(finestre["max"], 2.0)

    def test_esclusione_attacchi_test_dal_contesto(self) -> None:
        ua_attacco = "cyberai-attack/test/ep1"
        attacco = _evento(
            0, ip="10.0.0.9", user_agent=ua_attacco, request_id="r-attacco"
        )
        normale = _evento(10, request_id="r-normale")
        contesto = ContestoRun(
            run="test",
            eventi=[attacco, normale],
            manifest={},
            ore=1.0,
            episodi=[{"id_episodio": "ep1", "user_agent": ua_attacco}],
            richieste=[
                RichiestaAttacco(
                    id_episodio="ep1",
                    timestamp_utc=BASE,
                    ip="10.0.0.9",
                    path="/login",
                    request_id="r-attacco",
                )
            ],
        )
        eventi = diag.eventi_normali(contesto)
        self.assertEqual([e["request_id"] for e in eventi], ["r-normale"])
        self.assertEqual(
            diag.analizza_eventi(
                eventi, ore=1.0, finestra_sec=60, gap_sec=300, run="test"
            )["eventi"],
            1,
        )

    def test_split_prima_seconda_meta(self) -> None:
        eventi = [
            _evento(0, status=500),
            _evento(10, status=200),
            _evento(100, status=200),
            _evento(110, status=200),
        ]
        analisi = diag.analizza_eventi(
            eventi, ore=1.0, finestra_sec=60, gap_sec=300
        )
        self.assertEqual(analisi["prima_meta"]["eventi"], 2)
        self.assertEqual(analisi["seconda_meta"]["eventi"], 2)
        self.assertAlmostEqual(analisi["prima_meta"]["quota_5xx"], 0.5)
        self.assertEqual(analisi["seconda_meta"]["quota_5xx"], 0.0)

    def test_path_metodi_query_status(self) -> None:
        eventi = [
            _evento(0, percorso="/login", query=[("user", "a")], status=200),
            _evento(1, percorso="/login", query=[("user", "b")], status=404),
            _evento(
                2,
                metodo="POST",
                percorso="/search",
                query=[("q", "x")],
                status=500,
            ),
            _evento(3, percorso="/search", query=[("q", "y")], status=500),
            _evento(4, percorso="/search", query=[("q", "z")], status=200),
        ]
        analisi = diag.analizza_eventi(
            eventi, ore=1.0, finestra_sec=60, gap_sec=300
        )
        metodi = {nome: numero for nome, numero, _ in analisi["metodi"]}
        self.assertEqual(metodi, {"GET": 4, "POST": 1})
        self.assertEqual(analisi["percorsi"]["distinti"], 2)
        query = analisi["query"]
        self.assertEqual(query["coppie"], 2)
        self.assertAlmostEqual(query["p50"], 2.5)
        self.assertAlmostEqual(query["p95"], 2.95)
        self.assertEqual(query["max"], 3.0)
        self.assertAlmostEqual(analisi["status"]["2xx"], 0.4)
        self.assertAlmostEqual(analisi["status"]["4xx"], 0.2)
        self.assertAlmostEqual(analisi["status"]["5xx"], 0.4)

    def test_markdown_stabile_senza_gate_e_exit_code(self) -> None:
        primo = diag.analizza_eventi(
            [_evento(0, status=500), _evento(1, status=500)],
            ore=1.0,
            finestra_sec=60,
            gap_sec=300,
            run="train",
        )
        secondo = diag.analizza_eventi(
            [_evento(0, percorso="/altro", status=200)],
            ore=3.0,
            finestra_sec=60,
            gap_sec=300,
            run="test",
        )
        testo = diag.rendi_markdown([primo, secondo], finestra_sec=60, gap_sec=300)
        self.assertEqual(
            testo,
            diag.rendi_markdown([primo, secondo], finestra_sec=60, gap_sec=300),
        )
        self.assertIn("## Run `train`", testo)
        self.assertIn("## Run `test`", testo)

        contesti = {
            "train": ContestoRun("train", [_evento(0, status=500)], {}, 1.0, [], []),
            "cal": ContestoRun("cal", [_evento(0, status=200)], {}, 1.0, [], []),
            "test": ContestoRun("test", [_evento(0, status=200)], {}, 1.0, [], []),
        }
        config = {
            "RUNS_TRAIN": "train",
            "RUNS_CAL": "cal",
            "RUNS_TEST": "test",
            "WINDOW_SIZE_SEC": "60",
            "PROGRESSIONE_SESSION_GAP_SEC": "300",
        }
        standard = io.StringIO()
        with (
            patch.object(diag, "load_config", return_value=config),
            patch.object(
                diag,
                "carica_contesto",
                side_effect=lambda run, base, cfg, con_attacchi=False: contesti[run],
            ),
            redirect_stdout(standard),
        ):
            codice = diag.main()
        self.assertEqual(codice, 0)
        self.assertIn("## Run `train`", standard.getvalue())
        self.assertIn("## Run `test`", standard.getvalue())

    def test_file_mancanti_errore_esplicito(self) -> None:
        errore = io.StringIO()
        with (
            patch.object(
                diag, "load_config", side_effect=FileNotFoundError("config mancante")
            ),
            redirect_stderr(errore),
        ):
            codice = diag.main()
        self.assertEqual(codice, 1)
        self.assertIn("diagnostica_traffico:", errore.getvalue())


if __name__ == "__main__":
    unittest.main()
