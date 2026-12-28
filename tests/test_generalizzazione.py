#!/usr/bin/env python3
"""Controlli per la valutazione della run di conferma (generalizzazione)."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from src.esperimento.rilevatori.comuni import Allarme
from src.esperimento.valutazione import generalizzazione as gen
from src.esperimento.valutazione.dati import (
    COLONNE_ATTACCO,
    COLONNE_RICHIESTE,
    ContestoRun,
    RichiestaAttacco,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)


def stamp(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def config_prova() -> dict[str, str]:
    return {
        "DATA_DIR": "data",
        "RESULTS_DIR": "results",
        "MANIFEST_FILE_PATTERN": "run_<run>.json",
        "LOG_FILE_PATTERN": "<run>_nginx.log",
        "ATTACK_LOG_PATTERN": "registro_attacchi_<run>.csv",
        "REQUEST_LOG_PATTERN": "registro_richieste_<run>.csv",
        "WARMUP_DURATION_DEV": "10s",
        "INCIDENT_GAP_SEC": "300",
        "BOOTSTRAP_ALPHA": "0.05",
        "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
        "SCORE_DECIMAL_PLACES": "4",
        "MAX_BODY_LOG_BYTES": "131072",
        "MAX_URL_DECODE_PASSES": "2",
        "RUNS_CONFERMA": "lunga",
        "RUNS_TEST": "test1",
    }


def allarme(secondi: int, ip: str, request_id: str = "") -> Allarme:
    return Allarme(
        tentativo="finto",
        granularita="richiesta",
        timestamp_utc=BASE + timedelta(seconds=secondi),
        ip=ip,
        request_id=request_id,
        score=9.0,
        features={},
        valori_normali={},
    )


def episodio(
    id_ep: str,
    ip: str,
    inizio: int,
    fine: int,
    *,
    strumento: str = "gobuster",
) -> dict[str, str]:
    return {
        "id_episodio": id_ep,
        "inizio_utc": stamp(BASE + timedelta(seconds=inizio)),
        "fine_utc": stamp(BASE + timedelta(seconds=fine)),
        "ip_attaccante": ip,
        "strumento": strumento,
        "tipo_attacco": "scan",
        "categoria_owasp": "A05:2021",
        "bersaglio": "/",
        "famiglia": "scanning-rate",
        "difficolta": "media",
        "user_agent": f"cyberai-attack/test/{id_ep}",
    }


def evento(secondi: int, ip: str = "10.55.1.1") -> dict[str, object]:
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondi),
        "ip": ip,
        "path": "/",
        "raw_uri": "/",
        "user_agent": "Mozilla/5.0",
    }


def richiesta(id_ep: str, ip: str, secondi: int, request_id: str) -> RichiestaAttacco:
    return RichiestaAttacco(
        id_episodio=id_ep,
        timestamp_utc=BASE + timedelta(seconds=secondi),
        ip=ip,
        path="/",
        request_id=request_id,
    )


class TestCaricamentoConferma(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        self.config = config_prova()

    def _scrivi_manifest(
        self, *, con_fine: bool = True, fine_secondi: int = 3600
    ) -> None:
        manifest = {
            "run": "lunga",
            "profile": "dev",
            "start_run_utc": stamp(BASE),
            "planned_end_utc": stamp(BASE + timedelta(seconds=3600)),
        }
        if con_fine:
            manifest["end_run_utc"] = stamp(BASE + timedelta(seconds=fine_secondi))
        (self.root / "results" / "run_lunga.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

    def _scrivi_log(self) -> None:
        riga = {
            "timestamp": stamp(BASE + timedelta(seconds=60)),
            "ip": "10.55.1.1",
            "method": "GET",
            "uri": "/",
            "status": 200,
            "bytes_sent": 100,
            "user_agent": "Mozilla/5.0",
            "request_time": 0.1,
            "request_id": "r-1",
            "body": "",
        }
        (self.root / "data" / "lunga_nginx.log").write_text(
            json.dumps(riga) + "\n", encoding="utf-8"
        )

    def _scrivi_registri(self) -> None:
        (self.root / "data" / "registro_attacchi_lunga.csv").write_text(
            ",".join(COLONNE_ATTACCO) + "\n", encoding="utf-8"
        )
        (self.root / "data" / "registro_richieste_lunga.csv").write_text(
            ",".join(COLONNE_RICHIESTE) + "\n", encoding="utf-8"
        )

    def test_manifest_mancante_errore_chiaro(self) -> None:
        with self.assertRaises(FileNotFoundError) as ctx:
            gen.carica_contesto_conferma("lunga", self.root, self.config)
        self.assertIn("manifest", str(ctx.exception))
        self.assertIn("lunga", str(ctx.exception))

    def test_run_incompleta_errore_chiaro(self) -> None:
        self._scrivi_manifest(con_fine=False)
        with self.assertRaises(ValueError) as ctx:
            gen.carica_contesto_conferma("lunga", self.root, self.config)
        self.assertIn("incompleta", str(ctx.exception))
        self.assertIn("lunga", str(ctx.exception))

    def test_registro_attacchi_mancante_errore_chiaro(self) -> None:
        self._scrivi_manifest()
        self._scrivi_log()
        with self.assertRaises(FileNotFoundError) as ctx:
            gen.carica_contesto_conferma("lunga", self.root, self.config)
        self.assertIn("registro attacchi", str(ctx.exception))
        self.assertIn("lunga", str(ctx.exception))

    def test_run_troncata_rifiutata(self) -> None:
        self._scrivi_manifest(fine_secondi=600)
        self._scrivi_log()
        self._scrivi_registri()
        with self.assertRaises(ValueError) as ctx:
            gen.carica_contesto_conferma("lunga", self.root, self.config)
        self.assertIn("interrotta", str(ctx.exception))
        self.assertIn("lunga", str(ctx.exception))

    def test_run_completa_accettata(self) -> None:
        self._scrivi_manifest()
        self._scrivi_log()
        self._scrivi_registri()
        contesto = gen.carica_contesto_conferma("lunga", self.root, self.config)
        self.assertEqual(contesto.run, "lunga")
        self.assertGreater(contesto.ore, 0.0)
        self.assertEqual(contesto.episodi, [])


class TestValutaGeneralizzazione(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        self.config = config_prova()
        self.eventi_lunga = [evento(50), evento(200)]
        self.eventi_test = [evento(20, "10.55.1.2")]
        self.lunga = ContestoRun(
            run="lunga",
            eventi=self.eventi_lunga,
            manifest={},
            ore=2.0,
            episodi=[
                episodio("lunga-gobuster-01", "10.55.2.10", 100, 160),
                episodio("lunga-gobuster-02", "10.55.2.11", 300, 360),
                episodio("lunga-altro-01", "10.55.2.12", 500, 560, strumento="requests"),
            ],
            richieste=[
                richiesta("lunga-gobuster-01", "10.55.2.10", 105, "req-1"),
                richiesta("lunga-gobuster-02", "10.55.2.11", 305, "req-2"),
                richiesta("lunga-altro-01", "10.55.2.12", 505, "req-3"),
            ],
        )
        self.test1 = ContestoRun(
            run="test1",
            eventi=self.eventi_test,
            manifest={},
            ore=1.0,
            episodi=[episodio("test1-01", "10.56.2.1", 100, 160)],
            richieste=[richiesta("test1-01", "10.56.2.1", 105, "req-t1")],
        )
        self.train_events = [{"run": "train"}]
        self.val_events = [{"run": "val"}]
        self.val_context = ContestoRun(
            run="val", eventi=[], manifest={}, ore=3.0, episodi=[], richieste=[]
        )

    def _patches(self, modulo_finto: object, stato: object, chiamate: dict[str, list]):
        def prepara_rilevatore(*args, **kwargs):
            chiamate["prepara"].append((args, kwargs))
            return stato, {"soglia": 1.0}

        def carica_conferma(run, base, config):
            chiamate["conferma"].append(run)
            return self.lunga

        def carica_test(run, base, config):
            chiamate["test"].append(run)
            return self.test1

        return [
            patch.object(gen, "RILEVATORI_MATRICE", [
                ("01_base", "finto", modulo_finto),
                ("02_char_distribution", "finto", modulo_finto),
                ("03_hybrid", "finto", modulo_finto),
            ]),
            patch.object(gen, "prepara_train_val", return_value=(
                self.train_events, self.val_events, self.val_context
            )),
            patch.object(gen, "prepara_rilevatore", side_effect=prepara_rilevatore),
            patch.object(gen, "carica_contesto_conferma", side_effect=carica_conferma),
            patch.object(gen, "carica_contesto", side_effect=carica_test),
        ]

    def _modulo_finto(self) -> object:
        eventi_lunga = self.eventi_lunga
        eventi_test = self.eventi_test
        allarmi_lunga = [
            allarme(105, "10.55.2.10", "req-1"),
            allarme(400, "10.55.1.1"),
        ]
        allarmi_test = [allarme(110, "10.56.2.1", "req-t1")]

        class ModuloFinto:
            def __init__(self) -> None:
                self.chiamate: list[tuple[object, object]] = []
                self.punteggi_chiamato = False

            def punteggi(self, train, val, test, config):
                self.punteggi_chiamato = True
                raise AssertionError("nessun ricalcolo dei punteggi in valutazione")

            def punteggi_test(self, stato, test, config):
                self.chiamate.append((stato, test))
                if test is eventi_lunga:
                    return allarmi_lunga
                if test is eventi_test:
                    return allarmi_test
                raise AssertionError("eventi inattesi nel modulo finto")

        return ModuloFinto()

    def test_metriche_ic_recall_e_report(self) -> None:
        modulo = self._modulo_finto()
        stato = object()
        chiamate = {"prepara": [], "conferma": [], "test": []}
        patches = self._patches(modulo, stato, chiamate)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        risultati = gen.esegui_valutazione_generalizzazione(self.config, self.root)

        self.assertEqual(risultati["run"], "lunga")
        self.assertEqual(chiamate["conferma"], ["lunga"])
        self.assertEqual(chiamate["test"], ["test1"])
        self.assertEqual(len(chiamate["prepara"]), 3)
        for args, _kwargs in chiamate["prepara"]:
            self.assertIs(args[1], self.train_events)
            self.assertIs(args[2], self.val_events)
            self.assertIs(args[3], self.val_context)
        self.assertTrue(all(stato_c is stato for stato_c, _ in modulo.chiamate))
        self.assertFalse(modulo.punteggi_chiamato)

        base = risultati["rilevatori"]["01_base"]
        metriche = base["metriche"]
        self.assertEqual(metriche["ore"], 2.0)
        self.assertEqual(metriche["incidenti_falsi"], 1)
        self.assertIsNotNone(metriche["falsi_incidenti_ora_ic_inf"])
        self.assertIsNotNone(metriche["falsi_incidenti_ora_ic_sup"])
        gobuster = base["gobuster"]
        self.assertEqual(gobuster["episodi_totali"], 2)
        self.assertEqual(gobuster["episodi_rilevati"], 1)
        self.assertIsNotNone(gobuster["recall_episodio_ic_inf"])
        self.assertEqual(gobuster["ritardo_medio"], 5.0)
        cumulativo = base["metriche_cumulative"]
        self.assertEqual(cumulativo["ore"], 3.0)
        self.assertEqual(cumulativo["incidenti_falsi"], 1)

        testo = Path(risultati["report"]).read_text(encoding="utf-8")
        self.assertIn("generalizzazione_lunga.md", risultati["report"])
        for nome in ("01_base", "02_char_distribution", "03_hybrid"):
            self.assertIn(nome.replace("_", r"\_"), testo)
        self.assertIn("gobuster", testo)
        self.assertIn(r"IC 95\%", testo)
        self.assertIn("(1/2)", testo)
        self.assertIn("ore esposte (manifest)", testo)
        sintesi = (
            Path(risultati["report"])
            .with_name("generalizzazione_lunga_sintesi.md")
            .read_text(encoding="utf-8")
        )
        self.assertIn("esposizione aggiuntiva 2.00 ore", sintesi)
        self.assertIn("(1/2)", sintesi)
        self.assertIn(r"IC 95\%", sintesi)
        self.assertNotIn("soglie adottate", sintesi)
        for metadato in ("10.55.2.10", "10.55.1.1", "cyberai-attack"):
            self.assertNotIn(metadato, testo)

    def test_determinismo(self) -> None:
        chiamate = {"prepara": [], "conferma": [], "test": []}
        patches = self._patches(self._modulo_finto(), object(), chiamate)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        primo = gen.esegui_valutazione_generalizzazione(self.config, self.root)
        testo_primo = Path(primo["report"]).read_text(encoding="utf-8")
        sintesi_primo = (
            Path(primo["report"])
            .with_name("generalizzazione_lunga_sintesi.md")
            .read_text(encoding="utf-8")
        )
        secondo = gen.esegui_valutazione_generalizzazione(self.config, self.root)
        testo_secondo = Path(secondo["report"]).read_text(encoding="utf-8")
        sintesi_secondo = (
            Path(secondo["report"])
            .with_name("generalizzazione_lunga_sintesi.md")
            .read_text(encoding="utf-8")
        )
        self.assertEqual(testo_primo, testo_secondo)
        self.assertEqual(sintesi_primo, sintesi_secondo)
        self.assertEqual(primo["rilevatori"], secondo["rilevatori"])


if __name__ == "__main__":
    unittest.main()
