#!/usr/bin/env python3
"""Controlli Fase 7: spiegazione allarmi, esempi markdown, determinismo, no leakage."""
from __future__ import annotations

import builtins
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from src import spiegazione
from src.rilevatori_comuni import Allarme
from src.valutazione.dati import ContestoRun
from src.valutazione.esempi import scrivi_esempi_allarmi

BASE = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG: dict[str, str] = {
    "SCORE_DECIMAL_PLACES": "4",
    "RESULTS_DIR": "results",
}


def allarme(
    tentativo: str,
    granularita: str,
    sec: int,
    ip: str,
    request_id: str,
    score: float,
    features: dict[str, Any],
    normali: dict[str, Any],
    *,
    inizio: datetime | None = None,
    fine: datetime | None = None,
) -> Allarme:
    return Allarme(
        tentativo=tentativo,
        granularita=granularita,
        timestamp_utc=BASE + timedelta(seconds=sec),
        ip=ip,
        request_id=request_id,
        score=score,
        features=features,
        valori_normali=normali,
        finestra_start=inizio,
        finestra_end=fine,
    )


def esempi_per_rilevatore() -> list[Allarme]:
    """Un allarme sintetico con i campi reali di ciascun rilevatore."""
    return [
        allarme(
            "0",
            "richiesta",
            10,
            "2.2.2.2",
            "r0",
            12.5,
            {"lunghezza_uri": 80, "scarto_dalla_mediana": 68},
            {
                "mediana_lunghezza_uri": 12,
                "mad": 1,
                "mad_effettiva": 1,
                "k_mad": 5.0,
                "soglia": 5.0,
            },
        ),
        allarme(
            "A",
            "richiesta",
            20,
            "2.2.2.2",
            "rA",
            9.75,
            {
                "n_parametri": 3,
                "n_caratteri": 120,
                "parametri": ["id", "q"],
                "carattere_piu_raro": "%",
                "parametro_piu_raro": "q",
                "contributo": 2.5,
            },
            {"alfa_smoothing": 0.001, "percentile_val": 99.5, "n_parametri_train": 2, "soglia": 4.0},
        ),
        allarme(
            "B",
            "finestra",
            60,
            "2.2.2.2",
            "",
            0.87,
            {
                "n_richieste": 30.0,
                "quota_4xx": 0.5,
                "quota_5xx": 0.2,
                "lunghezza_media_parametri": 42.0,
                "quota_caratteri_speciali": 0.1,
                "entropia_path": 2.0,
                "n_path_distinti": 7.0,
            },
            {
                "percentile_val": 99.5,
                "contamination": "auto",
                "soglia": 0.55,
            },
            inizio=BASE + timedelta(seconds=0),
            fine=BASE + timedelta(seconds=60),
        ),
        allarme(
            "C",
            "finestra",
            120,
            "2.2.2.2",
            "",
            6.0,
            {"interni_senza_ingresso": 0, "path_mai_visti": 5},
            {
                "soglia": 5.0,
                "percentile_val": 99.5,
                "percentile_interni_senza_ingresso": 0.0,
                "percentile_path_mai_visti": 1.0,
            },
            inizio=BASE + timedelta(seconds=60),
            fine=BASE + timedelta(seconds=120),
        ),
        allarme(
            "ibrido",
            "richiesta",
            130,
            "2.2.2.2",
            "rI",
            7.25,
            {
                "p_payload": 0.001,
                "p_progressione": 0.2,
                "p_rate": 0.9,
                "p_min": 0.001,
                "p_fuso": 0.003,
                "componente": "payload",
                "score_payload": 3.0,
                "secondi_in_ingresso": 99,
                "tasso_deviante": 0.0,
                "parametri": ["q"],
            },
            {
                "metodo": "min-p Bonferroni",
                "n_val": 1000,
                "percentile_val": 99.5,
                "alpha": 0.005,
                "soglia": 0.5,
            },
        ),
    ]


def vieta_registro(orig: Any) -> Any:
    def guard(*args: Any, **kwargs: Any) -> Any:
        if any("registro_attacchi" in str(arg) for arg in args):
            raise AssertionError("lettura vietata di registro_attacchi.csv")
        return orig(*args, **kwargs)

    return guard


class SpiegazioneTest(unittest.TestCase):
    def test_spiega_allarme_per_ogni_rilevatore(self) -> None:
        for allarme_caso in esempi_per_rilevatore():
            with self.subTest(tentativo=allarme_caso.tentativo):
                campi = spiegazione.spiega_allarme(
                    allarme_caso, "GET /login?id=1"
                )
                self.assertEqual(campi["timestamp_utc"], allarme_caso.timestamp_utc.isoformat())
                self.assertEqual(campi["ip"], "2.2.2.2")
                self.assertIn("GET /login?id=1", campi["richiesta"])
                self.assertTrue(campi["feature"])
                self.assertTrue(campi["riferimento_normale"])
                # Il dettaglio tecnico cita almeno una feature del rilevatore.
                self.assertTrue(
                    any(chiave in campi["feature"] for chiave in allarme_caso.features)
                )
                # Ogni valore normale compare nel confronto con il normale.
                for chiave in allarme_caso.valori_normali:
                    self.assertIn(chiave, campi["riferimento_normale"])
                self.assertIn("Il rilevatore", campi["frase"])
                self.assertIn(str(allarme_caso.score), campi["frase"])

    def test_frase_contiene_feature_e_riferimenti(self) -> None:
        casi = {a.tentativo: a for a in esempi_per_rilevatore()}
        campi_0 = spiegazione.spiega_allarme(casi["0"], "GET /" + "a" * 79)
        self.assertIn("lunghezza_uri=80", campi_0["feature"])
        self.assertIn("scarto_dalla_mediana=68", campi_0["feature"])
        self.assertIn("mediana normale della lunghezza URI", campi_0["frase"])
        self.assertIn("5.00", campi_0["frase"])

        campi_c = spiegazione.spiega_allarme(casi["C"])
        self.assertIn("path_mai_visti=5", campi_c["feature"])
        self.assertIn("percentile normale dei path mai visti", campi_c["frase"])
        self.assertNotIn("interni_senza_ingresso=0", campi_c["feature"])
        self.assertIn("finestra", campi_c["richiesta"])

        campi_i = spiegazione.spiega_allarme(casi["ibrido"], "POST /search")
        self.assertIn("p_payload=0.0010", campi_i["feature"])
        self.assertIn("p_fuso=0.0030", campi_i["feature"])
        self.assertIn("alpha=0.0050", campi_i["riferimento_normale"])
        self.assertNotIn("p_rate", campi_i["feature"])
        self.assertIn("soglia alpha", campi_i["frase"])

    def test_ibrido_finestra_spiegato_come_finestra(self) -> None:
        fine = BASE + timedelta(seconds=60)
        allarme_caso = allarme(
            "ibrido",
            "finestra",
            60,
            "2.2.2.2",
            "",
            0.8,
            {
                "p_progressione": 0.001,
                "p_rate": 0.2,
                "p_min": 0.001,
                "p_fuso": 0.003,
                "componente": "progressione",
                "secondi_in_ingresso": 12.0,
                "tasso_deviante": 0.0,
            },
            {
                "metodo": "min-p Bonferroni",
                "n_val": 1000,
                "percentile_val": 99.5,
                "alpha": 0.005,
                "soglia": 5.2983,
            },
            inizio=fine - timedelta(seconds=60),
            fine=fine,
        )
        campi = spiegazione.spiega_allarme(allarme_caso)
        self.assertIn("finestra", campi["richiesta"])
        self.assertIn("finestra", campi["frase"])
        self.assertIn("p_fuso=0.0030", campi["feature"])
        self.assertIn("alpha=0.0050", campi["riferimento_normale"])

    def test_a_cita_carattere_e_parametro_piu_raro(self) -> None:
        casi = {a.tentativo: a for a in esempi_per_rilevatore()}
        campi_a = spiegazione.spiega_allarme(casi["A"], "GET /x")
        self.assertIn("carattere «%»", campi_a["frase"])
        self.assertIn("parametro q", campi_a["frase"])
        self.assertIn("è il più raro", campi_a["frase"])
        # Con n_parametri anomalo il campo feature elenca solo le anomalie.
        self.assertNotIn("carattere_piu_raro", campi_a["feature"])

        # Senza riferimenti normali, il campo feature elenca anche il raro.
        non_anomalo = replace(casi["A"], valori_normali={})
        campi_normale = spiegazione.spiega_allarme(non_anomalo, "GET /x")
        self.assertIn("carattere_piu_raro=%", campi_normale["feature"])
        self.assertIn("parametro_piu_raro=q", campi_normale["feature"])
        self.assertIn("contributo=2.50", campi_normale["feature"])
        self.assertIn("carattere «%»", campi_normale["frase"])

    def test_ogni_allarme_confronta_col_riferimento(self) -> None:
        for allarme_caso in esempi_per_rilevatore():
            with self.subTest(tentativo=allarme_caso.tentativo):
                confronti = [
                    c for c in spiegazione._contributi(allarme_caso) if c[2] is not None
                ]
                # B (iForest) non ha riferimenti per feature: solo contesto globale.
                if allarme_caso.tentativo != "B":
                    self.assertTrue(confronti)
                campi = spiegazione.spiega_allarme(allarme_caso, "GET /x")
                for chiave, valore, riferimento in confronti:
                    nome_rif, valore_rif, _ = riferimento
                    atteso = (
                        f"{spiegazione._etichetta(chiave)} vale "
                        f"{spiegazione.formatta_campo(chiave, valore)} e "
                    )
                    self.assertIn(atteso, campi["frase"])
                    self.assertIn(
                        f"{spiegazione._etichetta(nome_rif)} "
                        f"({spiegazione.formatta_campo(nome_rif, valore_rif)})",
                        campi["frase"],
                    )

        casi = {a.tentativo: a for a in esempi_per_rilevatore()}
        campi_a = spiegazione.spiega_allarme(casi["A"], "GET /x")
        self.assertIn("n_parametri_train=2", campi_a["riferimento_normale"])
        self.assertIn("supera", campi_a["frase"])
        self.assertNotIn("non supera", campi_a["frase"])

        # Nessuna feature anomala: _contributi ricade sui confronti non superati.
        c_fallback = replace(
            casi["C"],
            features={"interni_senza_ingresso": 0, "path_mai_visti": 0},
        )
        contributi_c = spiegazione._contributi(c_fallback)
        self.assertEqual(
            [chiave for chiave, _, _ in contributi_c],
            ["interni_senza_ingresso", "path_mai_visti"],
        )
        for _, valore, riferimento in contributi_c:
            self.assertIsNotNone(riferimento)
            nome_rif, valore_rif, verso = riferimento
            self.assertFalse(
                spiegazione._confronta(
                    valore, c_fallback.valori_normali[nome_rif], verso
                )
            )
        campi_c = spiegazione.spiega_allarme(c_fallback)
        self.assertIn("non supera", campi_c["frase"])
        self.assertNotIn(" e supera ", campi_c["frase"])

    def test_ordine_deterministico(self) -> None:
        allarmi = esempi_per_rilevatore()
        self.assertEqual(
            [a.request_id for a in spiegazione.ordina_allarmi(list(reversed(allarmi)))],
            [a.request_id for a in spiegazione.ordina_allarmi(allarmi)],
        )
        self.assertEqual(
            spiegazione.ordina_allarmi(list(reversed(allarmi))),
            sorted(allarmi, key=spiegazione._chiave_allarme),
        )

    def test_esempi_due_falsi_e_tipi_mancanti(self) -> None:
        attacchi = esempi_per_rilevatore()
        esempi = [
            {
                "allarme": attacchi[0],
                "richiesta": "GET /?id=1' OR 1=1",
                "attacco": True,
                "tipo": "sqli",
                "run": "test1",
                "rilevatore": "T0",
            },
            {
                "allarme": attacchi[1],
                "richiesta": "GET /?q=1' OR 1=1",
                "attacco": True,
                "tipo": "sqli",
                "run": "test1",
                "rilevatore": "A",
            },
            {
                "allarme": attacchi[2],
                "richiesta": "GET /a",
                "attacco": True,
                "tipo": "xss",
                "run": "test1",
                "rilevatore": "B",
            },
            {
                "allarme": attacchi[3],
                "richiesta": "GET /a",
                "attacco": False,
                "tipo": "",
                "run": "test1",
                "rilevatore": "C",
            },
            {
                "allarme": attacchi[4],
                "richiesta": "POST /search",
                "attacco": False,
                "tipo": "",
                "run": "test1",
                "rilevatore": "ibrido",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            percorso = spiegazione.scrivi_esempi_allarmi(
                Path(tmp) / "allarmi_esempi.md", esempi, ["sqli", "xss", "csrf"]
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertEqual(testo.count("### Tipo `sqli`"), 1)
        self.assertEqual(testo.count("### Tipo `xss`"), 1)
        self.assertEqual(testo.count("### Falso allarme"), 2)
        self.assertIn("`csrf`: nessun allarme nei test.", testo)
        for etichetta in (
            "**Timestamp UTC:**",
            "**IP:**",
            "**Richiesta:**",
            "**Feature che hanno contribuito:**",
            "**Valori normali di riferimento (percentile/soglia):**",
            "**Spiegazione:**",
        ):
            self.assertIn(etichetta, testo)

    def test_scrittura_deterministica(self) -> None:
        attacchi = esempi_per_rilevatore()
        esempi = [
            {
                "allarme": allarme_caso,
                "richiesta": "GET /x",
                "attacco": indice % 2 == 0,
                "tipo": "sqli" if indice % 2 == 0 else "",
                "run": "test1",
                "rilevatore": allarme_caso.tentativo,
            }
            for indice, allarme_caso in enumerate(attacchi)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            primo = spiegazione.scrivi_esempi_allarmi(
                Path(tmp) / "a.md", esempi, ["sqli"]
            )
            secondo = spiegazione.scrivi_esempi_allarmi(
                Path(tmp) / "b.md", list(reversed(esempi)), ["sqli"]
            )
            self.assertEqual(
                primo.read_text(encoding="utf-8"), secondo.read_text(encoding="utf-8")
            )

    def test_nessuna_lettura_registro(self) -> None:
        sorgente = Path(spiegazione.__file__).read_text(encoding="utf-8")
        self.assertNotIn("registro_attacchi", sorgente)
        with tempfile.TemporaryDirectory() as tmp, patch(
            "builtins.open", vieta_registro(builtins.open)
        ), patch.object(Path, "read_text", vieta_registro(Path.read_text)):
            for allarme_caso in esempi_per_rilevatore():
                spiegazione.spiega_allarme(allarme_caso, "GET /x")
            spiegazione.scrivi_esempi_allarmi(
                Path(tmp) / "esempi.md",
                [
                    {
                        "allarme": esempi_per_rilevatore()[0],
                        "richiesta": "GET /x",
                        "attacco": False,
                        "tipo": "",
                        "run": "test1",
                        "rilevatore": "T0",
                    }
                ],
                ["sqli"],
            )

    def test_integrazione_valutazione_usa_eventi_e_classifica(self) -> None:
        eventi = [
            {
                "timestamp_utc": BASE + timedelta(seconds=5),
                "ip": "2.2.2.2",
                "request_id": "att-1",
                "method": "GET",
                "raw_uri": "/login?id=1",
                "path": "/login",
            },
            {
                "timestamp_utc": BASE + timedelta(seconds=6),
                "ip": "1.1.1.1",
                "request_id": "norm-1",
                "method": "GET",
                "raw_uri": "/home",
                "path": "/home",
            },
        ]
        contesto = ContestoRun(
            run="test1",
            eventi=eventi,
            manifest={},
            ore=1.0,
            episodi=[
                {
                    "id_episodio": "ep1",
                    "ip_attaccante": "2.2.2.2",
                    "inizio_utc": (BASE + timedelta(seconds=4)).isoformat(),
                    "fine_utc": (BASE + timedelta(seconds=7)).isoformat(),
                    "tipo_attacco": "sqli",
                    "famiglia": "injection",
                }
            ],
            richieste=[],
        )
        attacco = allarme(
            "0",
            "richiesta",
            5,
            "2.2.2.2",
            "att-1",
            8.0,
            {"lunghezza_uri": 12, "scarto_dalla_mediana": 8},
            {"mediana_lunghezza_uri": 4, "mad_effettiva": 1, "soglia": 5.0},
        )
        falso = allarme(
            "A",
            "richiesta",
            6,
            "1.1.1.1",
            "norm-1",
            6.0,
            {"n_parametri": 1, "n_caratteri": 10, "parametri": ["q"]},
            {"percentile_val": 99.5, "soglia": 5.0},
        )
        risultati = {
            "rilevatori": {
                "T0": {"allarmi_test": [[attacco, falso]]},
                "A": {"allarmi_test": [[falso]]},
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            percorso = scrivi_esempi_allarmi(
                risultati, [contesto], CONFIG, Path(tmp)
            )
            self.assertEqual(
                percorso,
                Path(tmp) / "results" / "allarmi_esempi.md",
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertIn("GET /login?id=1", testo)
        self.assertIn("GET /home", testo)
        self.assertIn("### Tipo `sqli`", testo)
        self.assertIn("### Falso allarme", testo)
        self.assertNotIn("GET /login?id=1", testo.split("## Falsi allarmi")[1])


if __name__ == "__main__":
    unittest.main()
