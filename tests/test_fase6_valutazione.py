#!/usr/bin/env python3
"""Controlli D28: incidenti, matching UA/registri, punto operativo, bootstrap, 03_hybrid."""
from __future__ import annotations

import csv
import io
import json
import math
import shutil
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from src.esperimento.attacchi.challenges_lib.gruppi import GROUPS as CHALLENGE_GROUPS
from src.esperimento.attacchi.varianti_lib.dati import DIFFICOLTA, FAMIGLIE
from src.esperimento.dataset import load_config
from src.esperimento.formattazione import formatta_metrica, formatta_probabilita
from src.esperimento.rilevatori import rilevatore_03_hybrid as hybrid
from src.esperimento.rilevatori.comuni import Allarme, arrotonda_score
from src.esperimento.valutazione.bootstrap import bootstrap_appaiato, verifica_criteri
from src.esperimento.valutazione.caricamento import carica_contesto
from src.esperimento.valutazione.dati import (
    COLONNE_ATTACCO,
    COLONNE_RICHIESTE,
    ContestoRun,
    RichiestaAttacco,
    tipo_episodio,
)
from src.esperimento.valutazione.esecuzione import (
    _voce_curva_senza_candidati,
    esegui_valutazione,
)
from src.esperimento.valutazione.incidenti import _evento_e_attacco, raggruppa_incidenti
from src.esperimento.valutazione.intervalli import (
    intervallo_binomiale,
    intervallo_poisson,
)
from src.esperimento.valutazione.metriche import (
    aggrega_run,
    metriche_per_tipo,
    valuta_run,
)
from src.esperimento.valutazione.soglie import (
    filtra_candidati,
    punto_operativo_regola_fissa,
    scegli_punto_operativo,
)
from src.esperimento.valutazione.tabelle_valutazione import (
    _formatta_soglie,
    _leggi_falsi_incidenti,
    _righe_discussione,
    stampa_criteri,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE = datetime(2026, 1, 1, tzinfo=UTC)


def allarme(
    secondi: int,
    ip: str,
    *,
    request_id: str = "",
    score: float = 1.0,
    finestra_start: datetime | None = None,
    finestra_end: datetime | None = None,
) -> Allarme:
    timestamp = BASE + timedelta(seconds=secondi)
    return Allarme(
        tentativo="test",
        granularita="finestra" if finestra_start is not None else "richiesta",
        timestamp_utc=timestamp,
        ip=ip,
        request_id=request_id,
        score=score,
        features={},
        valori_normali={},
        finestra_start=finestra_start,
        finestra_end=finestra_end,
    )


def episodio(
    id_episodio: str,
    ip: str,
    inizio: int,
    fine: int,
    *,
    famiglia: str = "injection",
    difficolta: str = "facile",
    categoria: str = "A03",
    run: str = "test",
    strumento: str = "requests",
) -> dict[str, str]:
    return {
        "id_episodio": id_episodio,
        "inizio_utc": (BASE + timedelta(seconds=inizio)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fine_utc": (BASE + timedelta(seconds=fine)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ip_attaccante": ip,
        "strumento": strumento,
        "tipo_attacco": "test",
        "categoria_owasp": categoria,
        "bersaglio": "/login",
        "famiglia": famiglia,
        "difficolta": difficolta,
        "user_agent": f"cyberai-attack/{run}/{id_episodio}",
    }


CONFIG_MIN: dict[str, str] = {
    "DATA_DIR": "data",
    "RESULTS_DIR": "results",
    "SCORE_DECIMAL_PLACES": "4",
    "INCIDENT_GAP_SEC": "300",
    "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
    "MAX_FA_PER_HOUR": "1.0",
    "MARGINE_HARD_MIN": "0.15",
    "DEGRADO_MAX": "0.05",
    "SEED_BOOTSTRAP": "707",
    "BOOTSTRAP_RESAMPLES": "100",
    "BOOTSTRAP_ALPHA": "0.05",
    "CURVA_VAL_PERCENTILE": "95,99,99.5,99.9,99.99",
    "CHAR_DISTRIBUTION_SMOOTHING_ALPHA": "1e-3",
    "CHAR_DISTRIBUTION_VAL_PERCENTILE": "99.5",
    "BASE_MAD_K": "5.0",
    "WINDOW_SIZE_SEC": "60",
    "PROGRESSIONE_VAL_PERCENTILE": "99.5",
    "PROGRESSIONE_MIN_INTERIOR": "2",
    "ATTACK_LOG_PATTERN": "registro_attacchi_<run>.csv",
    "REQUEST_LOG_PATTERN": "registro_richieste_<run>.csv",
    "LOG_FILE_PATTERN": "<run>_nginx.log",
    "MANIFEST_FILE_PATTERN": "run_<run>.json",
}


class TestIncidenti(unittest.TestCase):
    def test_gruppo_massimale_e_gap(self) -> None:
        allarmi = [
            allarme(600, "10.0.0.1"),
            allarme(0, "10.0.0.1"),
            allarme(299, "10.0.0.1"),
            allarme(10, "10.0.0.2"),
        ]
        gruppi = raggruppa_incidenti(allarmi, 300)
        self.assertEqual([len(g) for g in gruppi], [2, 1, 1])
        self.assertEqual(
            [[int((a.timestamp_utc - BASE).total_seconds()) for a in g] for g in gruppi],
            [[0, 299], [10], [600]],
        )
        # Stesso risultato con ordine di input invertito: determinismo.
        self.assertEqual(
            gruppi, raggruppa_incidenti(list(reversed(allarmi)), 300)
        )

    def test_gap_negativo_errore(self) -> None:
        with self.assertRaises(ValueError):
            raggruppa_incidenti([], -1)


class TestIntervalli(unittest.TestCase):
    def test_poisson_esatto_pochi_eventi(self) -> None:
        inf, sup = intervallo_poisson(1, 3.7, 0.05)
        self.assertAlmostEqual(inf, 0.00684265, places=6)
        self.assertAlmostEqual(sup, 1.50584957, places=5)
        inf0, sup0 = intervallo_poisson(0, 3.7, 0.05)
        self.assertEqual(inf0, 0.0)
        self.assertAlmostEqual(sup0, -math.log(0.025) / 3.7, places=10)
        self.assertLessEqual(inf, 1 / 3.7)
        self.assertGreaterEqual(sup, 1 / 3.7)

    def test_poisson_argomenti_non_validi(self) -> None:
        with self.assertRaises(ValueError):
            intervallo_poisson(-1, 1.0)
        with self.assertRaises(ValueError):
            intervallo_poisson(1, 0.0)
        with self.assertRaises(ValueError):
            intervallo_poisson(1, 1.0, 1.0)

    def test_binomiale_clopper_pearson_valori_noti(self) -> None:
        inf, sup = intervallo_binomiale(5, 6, 0.05)
        self.assertAlmostEqual(inf, 0.358765, places=5)
        self.assertAlmostEqual(sup, 0.995789, places=5)
        inf0, sup0 = intervallo_binomiale(0, 6, 0.05)
        self.assertEqual(inf0, 0.0)
        self.assertAlmostEqual(sup0, 0.459258, places=5)
        inf6, sup6 = intervallo_binomiale(6, 6, 0.05)
        self.assertAlmostEqual(inf6, 0.540742, places=5)
        self.assertEqual(sup6, 1.0)

    def test_binomiale_simmetria_e_errori(self) -> None:
        inf, sup = intervallo_binomiale(1, 6, 0.05)
        inf_sym, sup_sym = intervallo_binomiale(5, 6, 0.05)
        self.assertAlmostEqual(inf, 1.0 - sup_sym, places=10)
        self.assertAlmostEqual(sup, 1.0 - inf_sym, places=10)
        with self.assertRaises(ValueError):
            intervallo_binomiale(0, 0)
        with self.assertRaises(ValueError):
            intervallo_binomiale(2, 1)


class TestMatching(unittest.TestCase):
    def setUp(self) -> None:
        self.ep = episodio("ep1", "10.55.2.10", 100, 200)
        self.richieste = [
            RichiestaAttacco(
                id_episodio="ep1",
                timestamp_utc=BASE + timedelta(seconds=110),
                ip="10.55.2.10",
                path="/login",
                request_id="r-attacco",
            ),
            RichiestaAttacco(
                id_episodio="ep1",
                timestamp_utc=BASE + timedelta(seconds=150),
                ip="10.55.2.10",
                path="/login",
                request_id="r-attacco-2",
            ),
        ]
        self.eventi = [
            {
                "timestamp_utc": BASE + timedelta(seconds=110),
                "ip": "10.55.2.10",
                "path": "/login",
                "user_agent": "cyberai-attack/test/ep1",
                "request_id": "r-attacco",
            },
            {
                "timestamp_utc": BASE + timedelta(seconds=130),
                "ip": "10.55.2.10",
                "path": "/login",
                "user_agent": "Mozilla/5.0",
                "request_id": "r-normale",
            },
        ]
        self.contesto = ContestoRun(
            run="test",
            eventi=self.eventi,
            manifest={},
            ore=1.0,
            episodi=[self.ep],
            richieste=self.richieste,
        )

    def test_puntuale_solo_se_copre_richiesta_attacco(self) -> None:
        vera = [allarme(110, "10.55.2.10", request_id="r-attacco")]
        metriche = valuta_run(vera, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], True)
        self.assertEqual(metriche["incidenti_veri"], 1)
        self.assertEqual(metriche["incidenti_falsi"], 0)

        falsa = [allarme(130, "10.55.2.10", request_id="r-normale")]
        metriche = valuta_run(falsa, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], False)
        self.assertEqual(metriche["incidenti_falsi"], 1)

    def test_senza_request_id_il_timestamp_non_basta(self) -> None:
        # Una richiesta senza request_id (non più prodotta dal caricamento) non
        # copre un allarme puntuale per la sola uguaglianza del timestamp.
        self.richieste.append(
            RichiestaAttacco(
                id_episodio="ep1",
                timestamp_utc=BASE + timedelta(seconds=170),
                ip="10.55.2.10",
                path="/login",
                request_id=None,
            )
        )
        allarmi = [allarme(170, "10.55.2.10", request_id="qualcosa")]
        metriche = valuta_run(allarmi, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], False)
        self.assertEqual(metriche["incidenti_falsi"], 1)

    def test_stesso_secondo_con_request_id_diversi_non_copre(self) -> None:
        # Due richieste nello stesso secondo/IP con request_id diversi restano
        # distinte: l'allarme copre solo quella con lo stesso request_id.
        self.richieste.append(
            RichiestaAttacco(
                id_episodio="ep1",
                timestamp_utc=BASE + timedelta(seconds=110),
                ip="10.55.2.10",
                path="/login",
                request_id="r-attacco-alt",
            )
        )
        allarmi = [allarme(110, "10.55.2.10", request_id="r-normale")]
        metriche = valuta_run(allarmi, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], False)
        self.assertEqual(metriche["incidenti_falsi"], 1)

        allarmi = [allarme(110, "10.55.2.10", request_id="r-attacco-alt")]
        metriche = valuta_run(allarmi, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], True)
        self.assertEqual(metriche["incidenti_falsi"], 0)

    def test_finestra_copre_richiesta_dentro_la_finestra(self) -> None:
        finestra = allarme(
            160,
            "10.55.2.10",
            finestra_start=BASE + timedelta(seconds=100),
            finestra_end=BASE + timedelta(seconds=160),
        )
        metriche = valuta_run([finestra], self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], True)
        fuori = allarme(
            400,
            "10.55.2.10",
            finestra_start=BASE + timedelta(seconds=340),
            finestra_end=BASE + timedelta(seconds=400),
        )
        metriche = valuta_run([fuori], self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], False)

    def test_senza_prefisso_ip_diverso_non_copre(self) -> None:
        allarmi = [allarme(110, "10.55.2.99", request_id="r-attacco")]
        metriche = valuta_run(allarmi, self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["episodi_valutati"][0]["rilevato"], False)
        self.assertNotIn("ATTACKER_IP_PREFIX", CONFIG_MIN)

    def test_richieste_normali_escludono_ua_attacco(self) -> None:
        metriche = valuta_run([], self.contesto, CONFIG_MIN)
        self.assertEqual(metriche["richieste_normali"], 1)

    def test_fallback_richiesta_attacco_senza_ua_usa_raw_uri(self) -> None:
        ts = BASE + timedelta(seconds=110)
        evento = {
            "timestamp_utc": ts,
            "ip": "10.55.2.10",
            "path": "/login",
            "raw_uri": "/login?next=%2Fhome",
            "user_agent": "Mozilla/5.0",
            "request_id": "r-query",
        }
        chiavi = {(ts, "10.55.2.10", "/login?next=%2Fhome")}
        self.assertTrue(_evento_e_attacco(evento, set(), chiavi))
        # Anche senza raw_uri il fallback usa path come chiave del registro.
        evento_solo_path = {**evento, "path": "/login?next=%2Fhome"}
        evento_solo_path.pop("raw_uri")
        self.assertTrue(_evento_e_attacco(evento_solo_path, set(), chiavi))


class TestMetricheAllarmi(unittest.TestCase):
    def _run(self, **valori: Any) -> dict[str, Any]:
        riga: dict[str, Any] = {
            "run": "test",
            "ore": 2.0,
            "allarmi": 5,
            "incidenti": 2,
            "incidenti_veri": 1,
            "incidenti_falsi": 1,
            "allarmi_falsi": 2,
            "richieste_normali": 500,
            "episodi_valutati": [],
        }
        riga.update(valori)
        return riga

    def test_nuovi_campi_e_vecchia_chiave_rimossa(self) -> None:
        metriche = aggrega_run([self._run()], CONFIG_MIN)
        self.assertAlmostEqual(
            metriche["falsi_allarmi_per_1000_richieste_normali"], 4.0
        )
        self.assertAlmostEqual(metriche["precision_allarmi"], 0.6)
        self.assertAlmostEqual(metriche["minuti_per_falso_incidente"], 120.0)
        self.assertNotIn("allarmi_per_1000_richieste_normali", metriche)
        # Le metriche usate dai criteri restano invariate.
        self.assertAlmostEqual(metriche["falsi_incidenti_ora"], 0.5)
        self.assertAlmostEqual(metriche["precision_incidenti"], 0.5)

    def test_zero_incidenti_falsi_e_zero_allarmi(self) -> None:
        metriche = aggrega_run(
            [
                self._run(
                    allarmi=0,
                    incidenti=0,
                    incidenti_veri=0,
                    incidenti_falsi=0,
                    allarmi_falsi=0,
                    richieste_normali=0,
                )
            ],
            CONFIG_MIN,
        )
        self.assertEqual(metriche["falsi_allarmi_per_1000_richieste_normali"], 0.0)
        self.assertEqual(metriche["precision_allarmi"], 1.0)
        self.assertIsNone(metriche["minuti_per_falso_incidente"])
        self.assertEqual(metriche["episodi_totali"], 0)
        self.assertEqual(metriche["episodi_non_rilevati"], 0)

    def test_episodi_totali_e_non_rilevati(self) -> None:
        episodi = [
            {
                "run": "test",
                "id_episodio": "ep-1",
                "difficolta": "facile",
                "famiglia": "injection",
                "categoria_owasp": "A03",
                "rilevato": True,
                "ritardo": 2.0,
            },
            {
                "run": "test",
                "id_episodio": "ep-2",
                "difficolta": "media",
                "famiglia": "accesso/IDOR",
                "categoria_owasp": "A01",
                "rilevato": False,
                "ritardo": None,
            },
            {
                "run": "test",
                "id_episodio": "ep-3",
                "difficolta": "difficile",
                "famiglia": "autenticazione",
                "categoria_owasp": "A07",
                "rilevato": False,
                "ritardo": None,
            },
        ]
        metriche = aggrega_run([self._run(episodi_valutati=episodi)], CONFIG_MIN)
        self.assertEqual(metriche["episodi_totali"], 3)
        self.assertEqual(metriche["episodi_non_rilevati"], 2)
        self.assertEqual(
            metriche["episodi_totali_tier"],
            {"facile": 1, "media": 1, "difficile": 1},
        )
        self.assertEqual(sum(metriche["episodi_mancati_tier"].values()), 2)
        self.assertAlmostEqual(metriche["recall_episodio"], 1 / 3)

    def test_lettura_umana_falsi_incidenti(self) -> None:
        self.assertEqual(
            _leggi_falsi_incidenti(
                {"falsi_incidenti_ora": 4.0533, "minuti_per_falso_incidente": 14.8},
            ),
            "4.05 (1 ogni 14.8 min)",
        )
        self.assertEqual(
            _leggi_falsi_incidenti(
                {"falsi_incidenti_ora": 0.0, "minuti_per_falso_incidente": None},
            ),
            "0.00 (nessuno)",
        )

    def test_formattazione_due_decimali_non_cambia_precisione_interna(self) -> None:
        config = dict(CONFIG_MIN)
        self.assertEqual(formatta_metrica(27.4777), "27.48")
        self.assertEqual(formatta_metrica(520.9844), "520.98")
        self.assertEqual(formatta_metrica(0.0), "0.00")
        self.assertEqual(formatta_probabilita(0.5), "0.5000")
        self.assertEqual(formatta_probabilita(0.0085), "0.0085")
        self.assertEqual(formatta_probabilita(0.0001), "0.0001")
        self.assertEqual(formatta_probabilita(0.0), "<0.0001")
        self.assertEqual(arrotonda_score(27.47774, config), 27.4777)


    def test_intervalli_esatti_e_distribuzione_ritardi(self) -> None:
        episodi = [
            {
                "run": "test",
                "id_episodio": "ep-1",
                "difficolta": "facile",
                "famiglia": "injection",
                "categoria_owasp": "A03",
                "rilevato": True,
                "ritardo": 10.0,
            },
            {
                "run": "test",
                "id_episodio": "ep-2",
                "difficolta": "media",
                "famiglia": "injection",
                "categoria_owasp": "A03",
                "rilevato": True,
                "ritardo": 30.0,
            },
            {
                "run": "test2",
                "id_episodio": "ep-3",
                "difficolta": "difficile",
                "famiglia": "scanning-rate",
                "categoria_owasp": "A05",
                "rilevato": False,
                "ritardo": None,
            },
        ]
        metriche = aggrega_run([self._run(episodi_valutati=episodi)], CONFIG_MIN)
        self.assertEqual(metriche["ritardo_medio"], 20.0)
        self.assertEqual(metriche["ritardo_mediano"], 20.0)
        self.assertEqual(metriche["ritardo_p95"], 29.0)
        self.assertEqual(metriche["episodi_rilevati"], 2)
        self.assertAlmostEqual(metriche["recall_episodio"], 2 / 3)
        self.assertLessEqual(
            metriche["recall_episodio_ic_inf"], metriche["recall_episodio"]
        )
        self.assertGreaterEqual(
            metriche["recall_episodio_ic_sup"], metriche["recall_episodio"]
        )
        self.assertIsNotNone(metriche["recall_categoria_ic"]["A03"]["inf"])
        self.assertIsNotNone(metriche["recall_tier_ic"]["facile"]["sup"])
        # 1 falso incidente in 2 h: IC Poisson esatto (Garwood).
        self.assertAlmostEqual(
            metriche["falsi_incidenti_ora_ic_inf"], 0.0253178 / 2.0, places=5
        )
        self.assertAlmostEqual(
            metriche["falsi_incidenti_ora_ic_sup"], 5.5716434 / 2.0, places=4
        )
        self.assertLessEqual(
            metriche["precision_incidenti_ic_inf"], metriche["precision_incidenti"]
        )
        self.assertGreaterEqual(
            metriche["precision_incidenti_ic_sup"], metriche["precision_incidenti"]
        )

    def test_ic_esatti_con_zero_eventi(self) -> None:
        metriche = aggrega_run(
            [
                self._run(
                    incidenti=0,
                    incidenti_veri=0,
                    incidenti_falsi=0,
                    allarmi=0,
                    allarmi_falsi=0,
                )
            ],
            CONFIG_MIN,
        )
        self.assertEqual(metriche["falsi_incidenti_ora_ic_inf"], 0.0)
        self.assertAlmostEqual(
            metriche["falsi_incidenti_ora_ic_sup"],
            -math.log(0.025) / 2.0,
            places=10,
        )
        self.assertEqual(metriche["falsi_allarmi_ora_ic_inf"], 0.0)
        self.assertIsNone(metriche["precision_incidenti_ic_inf"])
        self.assertIsNone(metriche["precision_incidenti_ic_sup"])


class TestDiscussioneGenerata(unittest.TestCase):
    def test_punti_dinamici_senza_numeri_cablati(self) -> None:
        risultati = {
            "rilevatori": {
                "03_hybrid": {
                    "punto_operativo": {
                        "soglie": {
                            "payload": 0.5,
                            "progressione": 0.0,
                            "rate": 0.0,
                            "enumerazione": 1.0,
                        }
                    }
                }
            },
            "metriche_test": {
                "03_hybrid": {
                    "episodi_valutati": [
                        {
                            "difficolta": "facile",
                            "famiglia": "altra-famiglia",
                            "rilevato": False,
                        },
                        {
                            "difficolta": "media",
                            "famiglia": "injection",
                            "rilevato": True,
                        },
                        {
                            "difficolta": "difficile",
                            "famiglia": "injection",
                            "rilevato": True,
                        },
                    ],
                    "recall_tier": {
                        "facile": 0.5,
                        "media": 0.75,
                        "difficile": 1.0,
                    },
                }
            },
        }
        testo = "\n".join(_righe_discussione(risultati))
        self.assertIn("micro-media", testo)
        self.assertIn("non una media di medie", testo)
        self.assertIn("finestra", testo)
        self.assertIn("request_id", testo)
        self.assertIn("progressione=0.00", testo)
        self.assertIn("altra-famiglia (1/1)", testo)
        self.assertNotIn("scanning-rate", testo)
        self.assertIn("facile 0.50", testo)
        self.assertIn("il livello più debole è facile", testo)


class TestTipiEpisodio(unittest.TestCase):
    def test_classifica_da_strumento(self) -> None:
        self.assertEqual(tipo_episodio({"strumento": "challenges"}), "challenge")
        self.assertEqual(tipo_episodio({"strumento": "gobuster"}), "gobuster")
        self.assertEqual(tipo_episodio({"strumento": "requests"}), "matrice")
        self.assertEqual(tipo_episodio({"strumento": ""}), "matrice")
        self.assertEqual(tipo_episodio({}), "matrice")

    def test_spiegazione_04_senza_riferimenti_non_crasha(self) -> None:
        from src.esperimento.rilevatori import spiegazione
        from src.esperimento.rilevatori.comuni import Allarme

        allarme = Allarme(
            tentativo="rilevatore_04_isolation_forest",
            granularita="finestra",
            timestamp_utc=BASE,
            ip="10.0.0.9",
            request_id="",
            score=0.4,
            features={"n_richieste": 12.0},
            valori_normali={"percentile_val": 99.5},
            finestra_start=BASE,
            finestra_end=BASE + timedelta(seconds=60),
        )
        campi = spiegazione.spiega_allarme(allarme)
        self.assertIn("n_richieste", campi["feature"])
        self.assertIn("percentile_val", campi["riferimento_normale"])
        self.assertIn("punteggio 0.40", campi["frase"])

    def test_metriche_per_tipo_tiene_falsi_incidenti_dell_intera_run(self) -> None:
        def episodio_valutato(id_ep: str, tipo: str) -> dict[str, Any]:
            return {
                "run": "test",
                "id_episodio": id_ep,
                "tipo": tipo,
                "difficolta": "diff" if tipo == "gobuster" else "facile",
                "famiglia": "injection" if tipo != "gobuster" else "scanning-rate",
                "categoria_owasp": "A03",
                "rilevato": True,
                "ritardo": 12.0,
            }

        metriche = {
            "ore": 2.0,
            "falsi_incidenti_ora": 1.5,
            "incidenti_falsi": 3,
            "episodi_valutati": [
                episodio_valutato("m1", "matrice"),
                episodio_valutato("m2", "matrice"),
                episodio_valutato("c1", "challenge"),
                episodio_valutato("g1", "gobuster"),
            ],
        }
        matrice = metriche_per_tipo(metriche, "matrice", CONFIG_MIN)
        self.assertEqual(matrice["falsi_incidenti_ora"], 1.5)
        self.assertEqual(matrice["episodi_totali"], 2)
        self.assertEqual(len(matrice["episodi_valutati"]), 2)
        challenge = metriche_per_tipo(metriche, "challenge", CONFIG_MIN)
        self.assertEqual(challenge["episodi_totali"], 1)
        gobuster = metriche_per_tipo(metriche, "gobuster", CONFIG_MIN)
        self.assertEqual(gobuster["episodi_totali"], 1)
        self.assertEqual(gobuster["falsi_incidenti_ora"], 1.5)


class TestPuntoOperativo(unittest.TestCase):
    def test_soglia_piu_sensibile_sotto_limite(self) -> None:
        candidati = [
            allarme(i * 1000, f"10.0.0.{i}", score=float(score))
            for i, score in enumerate([0.0, 1.0, 2.0, 3.0, 4.0])
        ]
        contesto_cal = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        punto = scegli_punto_operativo(candidati, contesto_cal, CONFIG_MIN)
        self.assertEqual(punto["tipo"], "calibrato_su_cal")
        self.assertEqual(punto["soglia"], 3.0)
        self.assertEqual(punto["falsi_incidenti_ora_cal"], 1.0)
        self.assertEqual(punto["allarmi_cal"], 1)
        self.assertNotIn("budget", punto)

    def test_voce_curva_fallback_con_soglie_per_componente(self) -> None:
        metriche = {"falsi_incidenti_ora": 0.0, "recall_tier": {}}
        voce = _voce_curva_senza_candidati(
            {"tipo": "calibrato_su_cal", "soglie": {"payload": 1.0, "rate": 2.0}},
            metriche,
        )
        self.assertIn("soglie", voce)
        self.assertNotIn("soglia", voce)
        self.assertEqual(_formatta_soglie(voce), "payload=1.00, rate=2.00")
        voce_fissa = _voce_curva_senza_candidati(
            {"tipo": "regola_fissa", "soglia": 5.0}, metriche
        )
        self.assertEqual(voce_fissa["soglia"], 5.0)
        self.assertEqual(_formatta_soglie(voce_fissa), "5.00")

    def test_soglie_per_componente_e_limite_union(self) -> None:
        config = {**CONFIG_MIN, "MAX_FALSE_INCIDENTS_PER_HOUR": "3.0"}
        contesto = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        candidati: list[Allarme] = []
        for indice, componente in enumerate(("payload", "progressione", "rate")):
            for passo in range(3):
                ts = BASE + timedelta(seconds=passo * 600)
                candidati.append(
                    replace(
                        allarme(
                            passo * 600,
                            f"10.0.{indice}.1",
                            request_id=f"{componente}-{passo}",
                            score=float(passo + 1),
                        ),
                        features={"componente": componente},
                    )
                )
                self.assertEqual(candidati[-1].timestamp_utc, ts)
        punto = scegli_punto_operativo(candidati, contesto, config)
        self.assertEqual(sorted(punto["soglie"]), ["payload", "progressione", "rate"])
        self.assertNotIn("budget", punto)
        self.assertNotIn("budget_per_componente", punto)
        self.assertLessEqual(punto["falsi_incidenti_ora_cal"], 3.0)
        attivi = filtra_candidati(candidati, punto["soglie"])
        falsi = len(
            raggruppa_incidenti(attivi, int(config["INCIDENT_GAP_SEC"]))
        ) / contesto.ore
        self.assertLessEqual(falsi, float(config["MAX_FALSE_INCIDENTS_PER_HOUR"]))

    def test_progressione_e_rate_oltre_soglia_sopravvivono(self) -> None:
        # Regressione P0: col soffitto dei p-value empirici questi punteggi non
        # potevano superare la soglia operativa; con soglie per componente sì.
        config = {**CONFIG_MIN, "MAX_FALSE_INCIDENTS_PER_HOUR": "3.0"}
        contesto = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        basi = {"payload": 0.5, "progressione": 1.0, "rate": 10.0}
        val: list[Allarme] = []
        for indice, componente in enumerate(("payload", "progressione", "rate")):
            for passo in range(3):
                ts = BASE + timedelta(seconds=passo * 600)
                finestra = componente != "payload"
                val.append(
                    Allarme(
                        tentativo="03_hybrid",
                        granularita="finestra" if finestra else "richiesta",
                        timestamp_utc=ts,
                        ip=f"10.1.{indice}.1",
                        request_id="" if finestra else f"v-{componente}-{passo}",
                        score=basi[componente] * (passo + 1),
                        features={"componente": componente},
                        valori_normali={},
                        finestra_start=ts - timedelta(seconds=60) if finestra else None,
                        finestra_end=ts if finestra else None,
                    )
                )
        punto = scegli_punto_operativo(val, contesto, config)
        self.assertEqual(punto["soglie"]["progressione"], 2.0)
        self.assertEqual(punto["soglie"]["rate"], 20.0)
        ts_test = BASE + timedelta(hours=2)
        test = [
            Allarme(
                tentativo="03_hybrid",
                granularita="finestra",
                timestamp_utc=ts_test,
                ip="10.2.0.1",
                request_id="",
                score=2.5,
                features={"componente": "progressione"},
                valori_normali={},
                finestra_start=ts_test - timedelta(seconds=60),
                finestra_end=ts_test,
            ),
            Allarme(
                tentativo="03_hybrid",
                granularita="finestra",
                timestamp_utc=ts_test,
                ip="10.2.0.2",
                request_id="",
                score=25.0,
                features={"componente": "rate"},
                valori_normali={},
                finestra_start=ts_test - timedelta(seconds=60),
                finestra_end=ts_test,
            ),
        ]
        attivi = filtra_candidati(test, punto["soglie"])
        self.assertEqual(
            sorted(a.features["componente"] for a in attivi),
            ["progressione", "rate"],
        )

    def test_filtra_candidati_stretta_e_conserva_soglia(self) -> None:
        candidati = [allarme(0, "1.1.1.1", score=1.0), allarme(1, "1.1.1.1", score=2.0)]
        filtrati = filtra_candidati(candidati, 1.0)
        self.assertEqual([a.score for a in filtrati], [2.0])
        self.assertEqual(filtrati[0].valori_normali["soglia"], 1.0)

    def test_t0_regola_fissa_dichiarata(self) -> None:
        contesto_cal = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=2.0, episodi=[], richieste=[]
        )
        punto = punto_operativo_regola_fissa(
            [allarme(0, "1.1.1.1")], contesto_cal, CONFIG_MIN, "regola fissa"
        )
        self.assertEqual(punto["tipo"], "regola_fissa")
        self.assertEqual(punto["falsi_incidenti_ora_cal"], 0.5)
        self.assertNotIn("budget", punto)

    def _brute_force(
        self,
        candidati: list[Allarme],
        contesto: ContestoRun,
        config: dict[str, str],
    ) -> dict[str, Any]:
        limite = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
        gap_sec = int(config["INCIDENT_GAP_SEC"])
        for soglia in sorted({float(a.score) for a in candidati}):
            allarmi = [a for a in candidati if a.score > soglia]
            incidenti = raggruppa_incidenti(allarmi, gap_sec)
            falsi_ora = len(incidenti) / contesto.ore
            if falsi_ora <= limite:
                return {
                    "tipo": "calibrato_su_cal",
                    "soglia": float(soglia),
                    "falsi_incidenti_ora_cal": falsi_ora,
                    "allarmi_cal": len(allarmi),
                }
        raise ValueError(
            "scegli_punto_operativo: nessuna soglia sotto il limite di falsi incidenti/ora"
        )

    def test_sweep_equivalente_brute_force_ponti_parita_ip_e_gap(self) -> None:
        contesto = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        # Ponte tra due gruppi: la soglia bassa fonde (1 incidente), quella alta no.
        casi: list[tuple[list[Allarme], dict[str, str], float]] = [
            (
                [
                    allarme(0, "10.0.0.1", request_id="a", score=2.0),
                    allarme(400, "10.0.0.1", request_id="c", score=2.0),
                    allarme(200, "10.0.0.1", request_id="b", score=1.0),
                    allarme(1000, "10.0.0.2", request_id="d", score=0.0),
                ],
                {"INCIDENT_GAP_SEC": "300", "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0"},
                1.0,
            ),
            # Parità di score, IP diversi e gap 0: uniscono solo timestamp uguali/IP uguale.
            (
                [
                    allarme(0, "10.0.0.1", request_id="a", score=2.0),
                    allarme(0, "10.0.0.1", request_id="b", score=2.0),
                    allarme(10, "10.0.0.1", request_id="c", score=3.0),
                    allarme(0, "10.0.0.2", request_id="d", score=2.0),
                    allarme(0, "10.0.0.1", request_id="e", score=1.0),
                ],
                {"INCIDENT_GAP_SEC": "0", "MAX_FALSE_INCIDENTS_PER_HOUR": "2.0"},
                2.0,
            ),
            # Limite zero seleziona la soglia massima (nessun allarme attivo).
            (
                [
                    allarme(0, "10.0.0.1", request_id="a", score=1.0),
                    allarme(300, "10.0.0.2", request_id="b", score=1.0),
                    allarme(600, "10.0.0.1", request_id="c", score=4.0),
                ],
                {"INCIDENT_GAP_SEC": "300", "MAX_FALSE_INCIDENTS_PER_HOUR": "0.0"},
                1.0,
            ),
        ]
        for candidati, extra, ore in casi:
            config = {**CONFIG_MIN, **extra}
            contesto_ore = replace(contesto, ore=ore)
            with self.subTest(extra=extra, ore=ore):
                self.assertEqual(
                    scegli_punto_operativo(candidati, contesto_ore, config),
                    self._brute_force(candidati, contesto_ore, config),
                )
        ponte = scegli_punto_operativo(casi[0][0], contesto, {**CONFIG_MIN, **casi[0][1]})
        self.assertEqual(ponte["soglia"], 0.0)
        self.assertEqual(ponte["allarmi_cal"], 3)

    def test_sweep_molti_score_entro_tempo_ragionevole(self) -> None:
        candidati = [
            allarme(
                (i % 500) * 20,
                f"10.0.0.{i % 25}",
                request_id=f"r-{i}",
                score=float(i),
            )
            for i in range(3000)
        ]
        contesto = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        inizio = time.perf_counter()
        punto = scegli_punto_operativo(candidati, contesto, CONFIG_MIN)
        elapsed = time.perf_counter() - inizio
        self.assertIn("soglia", punto)
        self.assertLess(elapsed, 5.0)


class TestBootstrapECriteri(unittest.TestCase):
    def _episodi(self) -> list[dict[str, Any]]:
        righe = []
        for i, tier in enumerate(("facile", "media", "difficile") * 2):
            ciclo = i // 3 + 1
            id_episodio = f"test-e{i}" if ciclo == 1 else f"test-e{i}-c{ciclo}"
            righe.append(
                {
                    "run": "test",
                    "id_episodio": id_episodio,
                    "difficolta": tier,
                    "famiglia": "injection",
                    "categoria_owasp": "A03",
                    "01_base": False,
                    "02_char_distribution": tier != "difficile" and i % 2 == 0,
                    "03_hybrid": True,
                    "04_isolation_forest": False,
                }
            )
        return righe

    def test_bootstrap_appaiato_deterministico_e_p_formula(self) -> None:
        episodi = self._episodi()
        primo = bootstrap_appaiato(episodi, CONFIG_MIN, "hard")
        secondo = bootstrap_appaiato(episodi, CONFIG_MIN, "hard")
        self.assertEqual(primo, secondo)
        self.assertEqual(primo["delta"], 1.0)
        self.assertEqual(primo["p_value"], 0.0)
        self.assertLessEqual(primo["ic_inf"], primo["delta"])
        self.assertGreaterEqual(primo["ic_sup"], primo["delta"])
        # I due episodi difficili appartengono a due cicli distinti.
        self.assertEqual(primo["cluster"], "ciclo")
        self.assertEqual(primo["n_cluster"], 2)
        self.assertEqual(primo["n_episodi"], 2)
        with self.assertRaisesRegex(ValueError, "modalita non valida"):
            bootstrap_appaiato(episodi, CONFIG_MIN, "macro")

    def test_bootstrap_cluster_per_ciclo_ricampiona_gruppi_interi(self) -> None:
        righe: list[dict[str, Any]] = []
        for ciclo in (1, 2):
            for indice in range(2):
                id_episodio = (
                    f"test-e{indice}" if ciclo == 1 else f"test-e{indice}-c{ciclo}"
                )
                righe.append(
                    {
                        "run": "test",
                        "id_episodio": id_episodio,
                        "difficolta": "difficile",
                        "famiglia": "injection",
                        "categoria_owasp": "A03",
                        "01_base": False,
                        "02_char_distribution": indice == 1,
                        "03_hybrid": indice == 0,
                        "04_isolation_forest": False,
                    }
                )
        risultato = bootstrap_appaiato(righe, CONFIG_MIN, "hard")
        self.assertEqual(risultato["cluster"], "ciclo")
        self.assertEqual(risultato["n_cluster"], 2)
        self.assertEqual(risultato["n_episodi"], 4)
        # Dentro ogni ciclo i due episodi si compensano: se i gruppi restano
        # interi il delta è sempre zero, ricampionando episodi singoli no.
        self.assertEqual(risultato["delta"], 0.0)
        self.assertEqual(risultato["ic_inf"], 0.0)
        self.assertEqual(risultato["ic_sup"], 0.0)
        self.assertEqual(risultato["p_value"], 1.0)

    def test_bootstrap_richiede_almeno_due_cicli(self) -> None:
        episodio = {
            "run": "test",
            "id_episodio": "test-e0",
            "difficolta": "difficile",
            "famiglia": "injection",
            "categoria_owasp": "A03",
            "01_base": False,
            "02_char_distribution": False,
            "03_hybrid": True,
            "04_isolation_forest": False,
        }
        with self.assertRaisesRegex(ValueError, "almeno 2 cicli"):
            bootstrap_appaiato([episodio], CONFIG_MIN, "hard")
        with self.assertRaisesRegex(ValueError, "senza id_episodio"):
            bootstrap_appaiato([{**episodio, "id_episodio": ""}], CONFIG_MIN, "hard")

    def test_verifica_criteri(self) -> None:
        articolo: dict[str, dict[str, Any]] = {
            "01_base": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.5, "media": 0.5, "difficile": 0.4},
            },
            "02_char_distribution": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.9, "media": 0.8, "difficile": 0.7},
            },
            "03_hybrid": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.96, "media": 0.86, "difficile": 0.9},
            },
            "04_isolation_forest": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.9, "media": 0.85, "difficile": 0.5},
            },
        }
        boot = {
            "delta": 0.0,
            "ic_inf": 0.0,
            "ic_sup": 0.1,
            "p_value": 0.5,
            "n_episodi": 4,
        }
        criteri = verifica_criteri(articolo, boot, CONFIG_MIN)
        self.assertTrue(criteri["hard"]["esito"])
        self.assertTrue(criteri["easy"]["esito"])
        self.assertTrue(criteri["medium"]["esito"])
        self.assertNotIn("macro", criteri)
        self.assertNotIn("budget", criteri)

    def test_criteri_includono_04_tra_i_concorrenti(self) -> None:
        articolo: dict[str, dict[str, Any]] = {
            "01_base": {"recall_tier": {"facile": 0.5, "media": 0.5, "difficile": 0.4}},
            "02_char_distribution": {
                "recall_tier": {"facile": 0.9, "media": 0.8, "difficile": 0.7}
            },
            "03_hybrid": {
                "recall_tier": {"facile": 0.96, "media": 0.86, "difficile": 0.9}
            },
            "04_isolation_forest": {
                "recall_tier": {"facile": 0.99, "media": 0.95, "difficile": 0.95}
            },
        }
        # 03_hybrid perde su easy e medium; lo stesso 04 entra tra i confronti.
        articolo["03_hybrid"] = {
            "recall_tier": {"facile": 0.85, "media": 0.86, "difficile": 0.9}
        }
        boot = {"delta": 0.0, "ic_inf": 0.0, "ic_sup": 0.1, "p_value": 0.5}
        criteri = verifica_criteri(articolo, boot, CONFIG_MIN)
        self.assertFalse(criteri["hard"]["esito"])
        self.assertFalse(criteri["easy"]["esito"])
        self.assertFalse(criteri["medium"]["esito"])
        self.assertNotIn("macro", criteri)

    def test_criteri_ignorano_falsi_incidenti(self) -> None:
        articolo: dict[str, dict[str, Any]] = {
            "01_base": {
                "falsi_incidenti_ora": 99.0,
                "recall_tier": {"facile": 0.5, "media": 0.5, "difficile": 0.4},
            },
            "02_char_distribution": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.9, "media": 0.8, "difficile": 0.7},
            },
            "03_hybrid": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.96, "media": 0.86, "difficile": 0.9},
            },
            "04_isolation_forest": {
                "falsi_incidenti_ora": 0.5,
                "recall_tier": {"facile": 0.9, "media": 0.85, "difficile": 0.5},
            },
        }
        boot = {"delta": 0.0, "ic_inf": 0.0, "ic_sup": 0.1, "p_value": 0.5, "n_episodi": 4}
        criteri = verifica_criteri(articolo, boot, CONFIG_MIN)
        for chiave in ("hard", "easy", "medium"):
            self.assertTrue(criteri[chiave]["esito"])
        self.assertNotIn("macro", criteri)
        self.assertNotIn("budget", criteri)


class TestHybrid(unittest.TestCase):
    def test_candidati_per_componente_e_determinismo(self) -> None:
        sequenza = ["/login", "/a", "/b", "/c"]
        train = [
            {
                "timestamp_utc": BASE + timedelta(seconds=i * 5),
                "ip": "10.0.0.1",
                "path": sequenza[i % len(sequenza)],
                "query_pairs": [("q", "abc")],
                "body_pairs": [],
                "request_id": f"tr-{i}",
                "method": "GET",
                "raw_uri": sequenza[i % len(sequenza)],
                "query": "q=abc",
                "body": "",
                "body_truncated": False,
                "percent_encoded_bytes": 0,
                "status": 200,
                "bytes_sent": 100,
                "request_time": 0.1,
                "user_agent": "Mozilla/5.0",
            }
            for i in range(40)
        ]
        val = [
            {
                **ev,
                "timestamp_utc": BASE + timedelta(hours=1, seconds=i * 5),
                "request_id": f"va-{i}",
            }
            for i, ev in enumerate(train)
        ]
        test = [
            {
                **train[0],
                "timestamp_utc": BASE + timedelta(hours=2),
                "request_id": "te-anomalo",
                "path": "/b",
                "raw_uri": "/b?q=" + "X" * 80,
                "query": "q=" + "X" * 80,
                "query_pairs": [("q", "X" * 80)],
            }
        ]
        config = dict(CONFIG_MIN)
        config["CHAR_DISTRIBUTION_SMOOTHING_ALPHA"] = "1e-3"
        primo = hybrid.punteggi(train, val, test, config)
        secondo = hybrid.punteggi(train, val, test, config)
        self.assertEqual(primo, secondo)
        allarmi = primo[1]
        self.assertTrue(allarmi)
        self.assertEqual(
            {a.features["componente"] for a in allarmi},
            {"payload", "progressione", "rate", "enumerazione"},
        )
        for allarme_hybrid in allarmi:
            f = allarme_hybrid.features
            self.assertEqual(allarme_hybrid.tentativo, "03_hybrid")
            self.assertNotIn("p_fuso", f)
            self.assertNotIn("p_min", f)
            self.assertEqual(f["componente"], allarme_hybrid.features["componente"])
            if f["componente"] == "payload":
                self.assertEqual(allarme_hybrid.granularita, "richiesta")
                self.assertTrue(allarme_hybrid.request_id)
                self.assertIsNone(allarme_hybrid.finestra_end)
                self.assertEqual(allarme_hybrid.score, f["score_payload"])
            else:
                self.assertEqual(allarme_hybrid.granularita, "finestra")
                self.assertEqual(allarme_hybrid.request_id, "")
                self.assertIsNotNone(allarme_hybrid.finestra_end)
                self.assertEqual(allarme_hybrid.timestamp_utc, allarme_hybrid.finestra_end)
                if f["componente"] == "progressione":
                    atteso = f["secondi_in_ingresso"]
                elif f["componente"] == "rate":
                    atteso = f["score_rate"]
                else:
                    atteso = f["score_enumerazione"]
                self.assertEqual(allarme_hybrid.score, atteso)
            self.assertEqual(
                allarme_hybrid.valori_normali["metodo"],
                "soglie per componente su val",
            )

    def test_candidati_espongono_punteggi_grezzi_e_n_val(self) -> None:
        config = dict(CONFIG_MIN)
        campioni = {
            "payload": [0.0] * 10,
            "progressione": [0.0] * 5,
            "rate": [0.0] * 5,
        }
        fine = BASE + timedelta(seconds=60)
        evento = {
            "timestamp_utc": fine - timedelta(seconds=1),
            "ip": "10.0.0.1",
            "request_id": "r-grezzo",
        }
        payload = Allarme(
            tentativo="02_char_distribution",
            granularita="richiesta",
            timestamp_utc=evento["timestamp_utc"],
            ip=evento["ip"],
            request_id="r-grezzo",
            score=11.0,
            features={"parametri": []},
            valori_normali={},
        )
        voce = {
            "evento": evento,
            "payload": payload,
            "progressione": 10.0,
            "rate": 0.0,
            "finestra": (fine, "10.0.0.1"),
        }
        n_val = {"payload": 10, "progressione": 5, "rate": 5, "enumerazione": 5}
        allarmi = hybrid._candidati_eventi([voce], campioni, config, n_val)
        per_componente = {a.features["componente"]: a for a in allarmi}
        self.assertEqual(
            set(per_componente),
            {"payload", "progressione", "rate", "enumerazione"},
        )
        payload_candidato = per_componente["payload"]
        self.assertEqual(payload_candidato.score, 11.0)
        self.assertEqual(payload_candidato.features["score_payload"], 11.0)
        self.assertEqual(payload_candidato.features["secondi_in_ingresso"], 10.0)
        self.assertEqual(payload_candidato.features["score_rate"], 0.0)
        self.assertAlmostEqual(payload_candidato.features["p_rate_grezzo"], 1.0)
        self.assertFalse(payload_candidato.features["rate_persistente"])
        self.assertEqual(payload_candidato.valori_normali["n_val"], 10)
        self.assertEqual(per_componente["progressione"].score, 10.0)
        self.assertEqual(per_componente["rate"].score, 0.0)
        self.assertEqual(per_componente["enumerazione"].score, 0.0)
        self.assertEqual(per_componente["progressione"].valori_normali["n_val"], 5)
        self.assertEqual(per_componente["rate"].valori_normali["n_val"], 5)
        self.assertEqual(per_componente["enumerazione"].valori_normali["n_val"], 5)

    def test_rileva_standalone_filtra_per_componente(self) -> None:
        config = dict(CONFIG_MIN)
        config["CHAR_DISTRIBUTION_VAL_PERCENTILE"] = "99.5"
        val = [
            replace(
                allarme(0, "10.0.0.1", request_id="v1", score=1.0),
                features={"componente": "payload"},
            ),
            replace(
                allarme(0, "10.0.0.1", score=2.0),
                features={"componente": "progressione"},
            ),
            replace(
                allarme(0, "10.0.0.1", score=3.0),
                features={"componente": "rate"},
            ),
        ]
        test = [
            replace(
                allarme(0, "10.0.0.1", request_id="t1", score=5.0),
                features={"componente": "payload"},
            ),
            replace(
                allarme(0, "10.0.0.1", score=6.0),
                features={"componente": "progressione"},
            ),
            replace(
                allarme(0, "10.0.0.1", score=0.5),
                features={"componente": "rate"},
            ),
        ]
        with (
            patch.object(hybrid, "prepara_punteggi", return_value=(val, {})),
            patch.object(hybrid, "punteggi_test", return_value=test),
        ):
            allarmi = hybrid.rileva([], [], [{}], config)
        self.assertEqual(
            [a.features["componente"] for a in allarmi],
            ["payload", "progressione"],
        )
        for allarme_hybrid in allarmi:
            self.assertIn("soglia", allarme_hybrid.valori_normali)
            self.assertIn("soglia_payload", allarme_hybrid.valori_normali)

    def test_campioni_finestra_non_distorcono_p_value_col_volume(self) -> None:
        config = dict(CONFIG_MIN)
        fine_val = BASE + timedelta(seconds=60)
        fine_test = BASE + timedelta(seconds=120)

        def val_componenti(n_eventi: int) -> list[dict[str, Any]]:
            return [
                {
                    "payload": allarme(
                        indice,
                        "10.0.0.1",
                        request_id=f"val-{indice}",
                        score=0.0,
                    ),
                    "progressione": 5.0,
                    "rate": 2.0,
                    "finestra": (fine_val, "10.0.0.1"),
                }
                for indice in range(n_eventi)
            ]

        campioni_1 = hybrid._campioni_val(val_componenti(1))
        campioni_5 = hybrid._campioni_val(val_componenti(5))
        self.assertEqual(len(campioni_1["payload"]), 1)
        self.assertEqual(len(campioni_5["payload"]), 5)
        self.assertEqual(campioni_1["progressione"], [5.0])
        self.assertEqual(campioni_5["progressione"], [5.0])
        self.assertEqual(campioni_1["rate"], [2.0])
        self.assertEqual(campioni_5["rate"], [2.0])

        evento = {
            "timestamp_utc": fine_test - timedelta(seconds=1),
            "ip": "10.0.0.1",
            "request_id": "test-w",
        }
        payload = Allarme(
            tentativo="02_char_distribution",
            granularita="richiesta",
            timestamp_utc=evento["timestamp_utc"],
            ip=evento["ip"],
            request_id="test-w",
            score=0.0,
            features={"parametri": []},
            valori_normali={},
        )
        voce = {
            "evento": evento,
            "payload": payload,
            "progressione": 10.0,
            "rate": 2.0,
            "finestra": (fine_test, "10.0.0.1"),
        }
        con_1 = hybrid._candidati_eventi([voce], campioni_1, config)
        con_5 = hybrid._candidati_eventi([voce], campioni_5, config)
        self.assertEqual(len(con_1), 4)
        self.assertEqual(
            [(a.features, a.score, a.valori_normali) for a in con_1],
            [(a.features, a.score, a.valori_normali) for a in con_5],
        )
        self.assertEqual(con_1[0].valori_normali["n_val"], 1)

    def test_un_allarme_finestra_per_finestra_e_ip(self) -> None:
        campioni = {"payload": [0.0] * 5, "progressione": [0.0] * 5, "rate": [0.0] * 5}
        config = dict(CONFIG_MIN)
        # Soglia alto e persistenza a un passo: la finestra 2 resta "rate".
        config["CHAR_DISTRIBUTION_VAL_PERCENTILE"] = "50"
        config["RATE_PERSISTENCE_K"] = "1"
        config["RATE_PERSISTENCE_M"] = "1"
        fine1 = BASE + timedelta(seconds=60)
        fine2 = BASE + timedelta(seconds=120)

        def voce(request_id: str, fine: datetime, payload: float, prog: float, rate: float):
            evento = {
                "timestamp_utc": fine - timedelta(seconds=1),
                "ip": "10.0.0.1",
                "request_id": request_id,
            }
            allarme_payload = Allarme(
                tentativo="02_char_distribution",
                granularita="richiesta",
                timestamp_utc=evento["timestamp_utc"],
                ip=evento["ip"],
                request_id=request_id,
                score=payload,
                features={"parametri": []},
                valori_normali={},
            )
            return {
                "evento": evento,
                "payload": allarme_payload,
                "progressione": prog,
                "rate": rate,
                "finestra": (fine, "10.0.0.1"),
            }

        componenti = [
            # Finestra 1: due vincite progressione -> un solo allarme finestra;
            # una vincita payload resta un allarme per richiesta.
            voce("e1", fine1, 0.0, 10.0, 0.0),
            voce("e2", fine1, 0.0, 10.0, 0.0),
            voce("e3", fine1, 20.0, 10.0, 0.0),
            # Finestra 2: vince rate -> un allarme finestra.
            voce("e4", fine2, 0.0, 0.0, 10.0),
        ]
        candidati = hybrid._candidati_eventi(componenti, campioni, config)
        soglie = {
            "payload": 5.0,
            "progressione": 5.0,
            "rate": 5.0,
            "enumerazione": 5.0,
        }
        allarmi = filtra_candidati(candidati, soglie)
        self.assertEqual(len(allarmi), 3)
        finestre = [a for a in allarmi if a.granularita == "finestra"]
        richieste = [a for a in allarmi if a.granularita == "richiesta"]
        self.assertEqual(len(finestre), 2)
        self.assertEqual(len(richieste), 1)
        self.assertEqual(richieste[0].request_id, "e3")
        self.assertEqual(richieste[0].features["componente"], "payload")
        per_fine = {a.timestamp_utc: a for a in finestre}
        self.assertEqual(per_fine[fine1].features["componente"], "progressione")
        self.assertEqual(per_fine[fine1].request_id, "")
        self.assertEqual(per_fine[fine1].finestra_start, fine1 - timedelta(seconds=60))
        self.assertEqual(per_fine[fine1].finestra_end, fine1)
        self.assertEqual(per_fine[fine2].features["componente"], "rate")
        self.assertEqual(len({a.finestra_end for a in finestre}), 2)
        self.assertEqual(per_fine[fine1].valori_normali["soglia"], 5.0)
        self.assertEqual(
            per_fine[fine1].valori_normali["soglia_progressione"], 5.0
        )
        self.assertEqual(per_fine[fine1].valori_normali["soglia_rate"], 5.0)
        self.assertEqual(per_fine[fine1].valori_normali["soglia_payload"], 5.0)

    def test_riusa_c_progressione_non_duplicata(self) -> None:
        evento = {
            "timestamp_utc": BASE,
            "ip": "10.0.0.1",
            "path": "/login",
            "query_pairs": [],
            "body_pairs": [],
            "request_id": "r",
            "method": "GET",
            "raw_uri": "/login",
            "query": "",
            "body": "",
            "body_truncated": False,
            "percent_encoded_bytes": 0,
            "status": 200,
            "bytes_sent": 1,
            "request_time": 0.1,
            "user_agent": "Mozilla/5.0",
        }
        config = dict(CONFIG_MIN)
        with patch.object(
            hybrid,
            "punteggi_progressione",
            wraps=hybrid.punteggi_progressione,
        ) as cattura:
            hybrid.punteggi([evento], [evento], [evento], config)
        self.assertTrue(cattura.called)


class TestIntegrazioneD28(unittest.TestCase):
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
        self.config = load_config(self.root / "config" / "config.env")
        self.config.update(
            {
                "RUNS_TEST": "test",
                "BOOTSTRAP_RESAMPLES": "100",
            }
        )

    def _stamp(self, dt: datetime) -> str:
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _linea(self, ts: datetime, rid: str, ip: str, ua: str, uri: str) -> str:
        return json.dumps(
            {
                "timestamp": self._stamp(ts),
                "ip": ip,
                "method": "GET",
                "uri": uri,
                "status": 200,
                "bytes_sent": 100,
                "user_agent": ua,
                "request_time": 0.1,
                "request_id": rid,
                "body": "",
            }
        )

    def _scrivi_run(
        self, run: str, righe: list[str], durata: timedelta
    ) -> None:
        righe = sorted(righe, key=lambda riga: json.loads(riga)["timestamp"])
        (self.root / "data" / f"{run}_nginx.log").write_text(
            "\n".join(righe) + "\n", encoding="utf-8"
        )
        fine = BASE + durata
        (self.root / "results" / f"run_{run}.json").write_text(
            json.dumps(
                {
                    "run": run,
                    "profile": "dev",
                    "start_run_utc": self._stamp(BASE),
                    "end_run_utc": self._stamp(fine),
                    "planned_end_utc": self._stamp(fine),
                }
            ),
            encoding="utf-8",
        )

    def _scrivi_registri(
        self,
        run: str,
        episodi: list[dict[str, str]],
        richieste: list[dict[str, str]],
    ) -> None:
        for nome, colonne, righe in (
            ("ATTACK_LOG_PATTERN", COLONNE_ATTACCO, episodi),
            ("REQUEST_LOG_PATTERN", COLONNE_RICHIESTE, richieste),
        ):
            percorso = self.root / "data" / self.config[nome].replace("<run>", run)
            with percorso.open("w", encoding="utf-8", newline="") as handle:
                scrittore = csv.DictWriter(handle, fieldnames=list(colonne))
                scrittore.writeheader()
                scrittore.writerows(righe)

    def _costruisci(self) -> None:
        def normali(run: str, n: int = 30) -> list[str]:
            return [
                self._linea(
                    BASE + timedelta(seconds=120 + i * 50),
                    f"{run}-n-{i}",
                    "10.55.1.1",
                    "Mozilla/5.0",
                    "/login",
                )
                for i in range(n)
            ]

        self._scrivi_run("train", normali("train"), timedelta(hours=1))
        self._scrivi_run("cal", normali("cal"), timedelta(hours=1))
        run = "test"
        uri = "/login?q=" + "a" * 40
        righe = normali(run)
        episodi: list[dict[str, str]] = []
        richieste: list[dict[str, str]] = []

        def aggiungi(
            id_ep: str,
            ip: str,
            inizio: int,
            famiglia: str,
            difficolta: str,
            strumento: str = "requests",
        ) -> None:
            ep = episodio(
                id_ep,
                ip,
                inizio,
                inizio + 100,
                famiglia=famiglia,
                difficolta=difficolta,
                run=run,
                strumento=strumento,
            )
            episodi.append(ep)
            ua = f"cyberai-attack/{run}/{id_ep}"
            ts = BASE + timedelta(seconds=inizio + 10)
            righe.append(self._linea(ts, f"{run}-{id_ep}", ip, ua, uri))
            richieste.append(
                {
                    "timestamp_utc": self._stamp(ts),
                    "ip": ip,
                    "metodo": "GET",
                    "path": uri,
                    "user_agent": ua,
                }
            )

        specifiche = [
            ("ep-facile", "injection", "facile"),
            ("ep-media", "accesso/IDOR", "media"),
            ("ep-difficile", "autenticazione", "difficile"),
            ("ep-facile-c2", "injection", "facile"),
            ("ep-media-c2", "accesso/IDOR", "media"),
            ("ep-difficile-c2", "autenticazione", "difficile"),
        ]
        for indice, (id_ep, famiglia, tier) in enumerate(specifiche):
            aggiungi(id_ep, f"10.55.2.{10 + indice}", 200 + indice * 400, famiglia, tier)
        aggiungi(
            "challenge-injection-1",
            "10.55.3.1",
            2600,
            "injection",
            "challenge",
            strumento="challenges",
        )
        aggiungi(
            "test-gobuster-01",
            "10.55.3.2",
            2800,
            "scanning-rate",
            "media",
            strumento="gobuster",
        )
        self._scrivi_run(run, righe, timedelta(hours=1))
        self._scrivi_registri(run, episodi, richieste)

    def test_esegui_e_tabelle_in_tempdir(self) -> None:
        self._costruisci()
        self.assertNotIn("ATTACKER_IP_PREFIX", self.config)
        risultati = esegui_valutazione(self.config, self.root)
        self.assertEqual(
            set(risultati["metriche_test"]),
            {
                "01_base",
                "02_char_distribution",
                "03_hybrid",
                "04_isolation_forest",
            },
        )
        warmup = int(self.config["WARMUP_DURATION_DEV"].rstrip("s"))
        self.assertAlmostEqual(
            risultati["metriche_test"]["01_base"]["ore"],
            (3600 - warmup) / 3600.0,
        )
        self.assertEqual(
            len(risultati["metriche_test"]["01_base"]["episodi_valutati"]), 6
        )
        self.assertEqual(
            len(risultati["metriche_challenge"]["01_base"]["episodi_valutati"]), 1
        )
        self.assertEqual(
            len(risultati["metriche_gobuster"]["01_base"]["episodi_valutati"]), 1
        )
        for nome in (
            "tabella_valutazione",
            "tabella_precisione",
            "criteri_accettazione",
            "bootstrap_appaiato",
            "confronto_difficolta",
            "confronto_famiglie",
            "confronto_challenge",
            "confronto_gobuster",
            "confronto_figura",
            "qualita_run",
        ):
            percorso = Path(risultati[nome])
            self.assertTrue(percorso.is_file())
            self.assertEqual(percorso.parent, self.root / "results")
        testo_val = Path(risultati["tabella_valutazione"]).read_text(encoding="utf-8")
        testo_prec = Path(risultati["tabella_precisione"]).read_text(encoding="utf-8")
        self.assertIn(
            r"\captionof{table}{Rilevamento degli attacchi con le soglie adottate.}",
            testo_val,
        )
        self.assertNotIn("Precisione e falsi allarmi", testo_val)
        self.assertEqual(testo_val.count(r"\begin{tabulary}"), 1)
        self.assertNotIn("## Tabella di valutazione", testo_val)
        self.assertIn("(nessuno)", testo_val)
        self.assertNotIn("Nota: falsi allarmi/1000", testo_val)
        self.assertNotIn("Rilevatori:", testo_val)
        self.assertIn(r"\begin{tabulary}{\linewidth}", testo_val)
        self.assertNotIn(r"\begin{longtable}", testo_val)
        self.assertIn(
            r"\textbf{rilevatore} & \textbf{soglie adottate} & ", testo_val
        )
        self.assertRegex(testo_val, r"p\{0\.\d+\\linewidth\}")
        for nome in (
            "01_base",
            "02_char_distribution",
            "03_hybrid",
            "04_isolation_forest",
        ):
            self.assertIn(nome.replace("_", "\\_") + " &", testo_val)
        self.assertNotRegex(testo_val, r"(?m)^\d+ & ")
        self.assertIn("recall episodi (mancati/totale)", testo_val)
        self.assertRegex(testo_val, r"\(\d+/\d+ mancati\)")
        self.assertIn("ore esposte (h)", testo_val)
        self.assertIn("falsi incidenti/ora in calibrazione", testo_val)
        self.assertIn("n.d.", testo_val)
        self.assertNotIn("budget", testo_val.lower())
        self.assertIn(r"IC 95\%", testo_val)
        self.assertIn("ritardo episodi rilevati (s) media/mediana/p95", testo_val)
        self.assertRegex(testo_val, r"\[\d+\.\d+–\d+\.\d+\]")
        self.assertRegex(testo_val, r"\(\d+/\d+ incidenti\)")
        self.assertIn(
            r"\captionof{table}{Precisione e falsi allarmi dei quattro rilevatori sul test.}",
            testo_prec,
        )
        self.assertEqual(testo_prec.count(r"\begin{tabulary}"), 1)
        self.assertIn(
            r"\textbf{rilevatore} & \textbf{precisione incidenti (veri/totale) [IC 95\%]} & ",
            testo_prec,
        )
        self.assertIn("precisione allarmi (veri/allarmi)", testo_prec)
        self.assertIn("falsi allarmi/1000 richieste normali (falsi/normali)", testo_prec)
        self.assertIn(r"IC 95\%", testo_prec)
        self.assertRegex(testo_prec, r"\(\d+/\d+\)")
        self.assertIn("Precisione sugli incidenti", testo_prec)
        self.assertNotIn("Nota: falsi allarmi/1000", testo_prec)
        self.assertNotIn(r"\begin{longtable}", testo_prec)
        for nome in (
            "01_base",
            "02_char_distribution",
            "03_hybrid",
            "04_isolation_forest",
        ):
            self.assertIn(nome.replace("_", "\\_") + " &", testo_prec)
        self.assertNotRegex(testo_prec, r"(?m)^\d+ & ")
        for metriche in risultati["metriche_test"].values():
            self.assertIn("falsi_allarmi_per_1000_richieste_normali", metriche)
            self.assertIn("precision_allarmi", metriche)
            self.assertIn("minuti_per_falso_incidente", metriche)
            self.assertIn("episodi_totali", metriche)
            self.assertIn("episodi_non_rilevati", metriche)
            self.assertNotIn("allarmi_per_1000_richieste_normali", metriche)
        self.assertIn("calibrato su calibrazione", testo_val)
        self.assertNotIn("calibrato_su_cal", testo_val)
        self.assertNotIn("calibrato_su_val", testo_val)
        self.assertRegex(testo_val, r"\\texttt\{soglia=[0-9]")
        self.assertRegex(testo_val, r"\\texttt\{soglie=\(enumerazione=[0-9]")
        testo_qualita = Path(risultati["qualita_run"]).read_text(encoding="utf-8")
        self.assertIn(
            "Table: Controllo qualità della run di test: copertura degli episodi "
            "e stato delle richieste.",
            testo_qualita,
        )
        self.assertIn(
            "| categoria | episodi attesi | episodi eseguiti | episodi mancanti |",
            testo_qualita,
        )
        attesi_matrice = (
            len(FAMIGLIE)
            * len(DIFFICOLTA)
            * int(self.config["EPISODI_PER_CELLA"])
            * 2
        )
        attesi_challenge = sum(len(gruppo) for gruppo in CHALLENGE_GROUPS.values())
        attesi_gobuster = int(self.config["GENERALIZZAZIONE_EPISODI"])
        self.assertIn(
            f"| matrice | {attesi_matrice} | 6 | {attesi_matrice - 6} |",
            testo_qualita,
        )
        self.assertIn(
            f"| challenge | {attesi_challenge} | 1 | {attesi_challenge - 1} |",
            testo_qualita,
        )
        self.assertIn(
            f"| gobuster | {attesi_gobuster} | 1 | {attesi_gobuster - 1} |",
            testo_qualita,
        )
        self.assertIn("| **totale** |", testo_qualita)
        self.assertIn("risposte 5xx o timeout", testo_qualita)
        self.assertIn("0 (0.0%)", testo_qualita)
        self.assertIn("Durata run: 3600.0 s.", testo_qualita)
        self.assertIn("Finestra warmup: dev (10.0 s)", testo_qualita)
        for proibita in (
            "budget",
            "macro",
            "baseline",
            "opaco",
            "armonizzato",
            "fuori confronto",
        ):
            self.assertNotIn(proibita, testo_qualita.lower())
        for proibita in ("budget", "macro", "baseline"):
            self.assertNotIn(proibita, testo_val.lower())
            self.assertNotIn(proibita, testo_prec.lower())
        testo_criteri = Path(risultati["criteri_accettazione"]).read_text(
            encoding="utf-8"
        )
        testo_boot = Path(risultati["bootstrap_appaiato"]).read_text(
            encoding="utf-8"
        )
        self.assertNotIn("budget", testo_criteri.lower())
        self.assertNotIn("falsi incidenti", testo_criteri)
        self.assertIn("| hard |", testo_criteri)
        self.assertIn("| easy |", testo_criteri)
        self.assertIn("| medium |", testo_criteri)
        self.assertNotIn("macro", testo_criteri)
        self.assertIn(
            "Table: Criteri di accettazione e relativo esito.", testo_criteri
        )
        self.assertNotIn("### Criteri di accettazione", testo_criteri)
        self.assertNotIn("Table: Verifica con bootstrap", testo_criteri)
        self.assertIn(
            "Table: Verifica con bootstrap appaiato a cluster per ciclo della matrice.",
            testo_boot,
        )
        self.assertIn("cluster (n)", testo_boot)
        self.assertIn("ciclo (2)", testo_boot)
        self.assertNotIn("run (2)", testo_boot)
        self.assertNotIn("macro", testo_boot)
        self.assertIn("`bootstrap=", testo_boot)
        self.assertIn("`resample=", testo_boot)
        self.assertIn("`alpha=", testo_boot)
        self.assertNotIn("Table: Criteri di accettazione", testo_boot)
        for nome in ("01_base", "02_char_distribution"):
            self.assertEqual(risultati["metriche_test"][nome]["falsi_allarmi_ora"], 0.0)
        testo_difficolta = Path(risultati["confronto_difficolta"]).read_text(
            encoding="utf-8"
        )
        testo_famiglie = Path(risultati["confronto_famiglie"]).read_text(
            encoding="utf-8"
        )
        testo_challenge = Path(risultati["confronto_challenge"]).read_text(
            encoding="utf-8"
        )
        testo_gobuster = Path(risultati["confronto_gobuster"]).read_text(
            encoding="utf-8"
        )
        testo_figura = Path(risultati["confronto_figura"]).read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "Table: Confronto rilevatore × difficoltà: recall e falsi allarmi/ora.",
            testo_difficolta,
        )
        self.assertNotIn("budget", testo_difficolta.lower())
        self.assertIn("ha il recall per episodio più alto.", testo_difficolta)
        self.assertIn(
            "Recall per difficoltà = quota di episodi rilevati", testo_difficolta
        )
        self.assertIn("unità: 1/h", testo_difficolta)
        self.assertIn("micro-media", testo_difficolta)
        self.assertIn("finestra/IP", testo_difficolta)
        self.assertIn("request_id", testo_difficolta)
        self.assertIn("progressione=", testo_difficolta)
        self.assertIn("Mancati di 03_hybrid", testo_difficolta)
        self.assertIn("livello più debole", testo_difficolta)
        self.assertIn("facile ", testo_difficolta)
        self.assertIn("difficile ", testo_difficolta)
        self.assertNotIn("vincitore=", testo_difficolta)
        self.assertNotIn("FA/ora=", testo_difficolta)
        self.assertIn("Table: Recall per famiglia di attacco.", testo_famiglie)
        self.assertIn("Recall = quota di episodi rilevati per famiglia", testo_famiglie)
        self.assertIn("| 04_isolation_forest |", testo_famiglie)
        self.assertIn(
            "Table: Recall per categoria OWASP sulle challenge.", testo_challenge
        )
        self.assertIn("04_isolation_forest", testo_challenge)
        self.assertIn("Clopper-Pearson", testo_challenge)
        self.assertRegex(testo_challenge, r"\[\d+\.\d+–\d+\.\d+\]")
        self.assertRegex(testo_challenge, r"\(\d+/\d+\)")
        self.assertIn(
            "Recall = quota di episodi rilevati (da 0 a 1)", testo_challenge
        )
        self.assertIn(
            "Table: Riepilogo degli episodi gobuster nella run di test.",
            testo_gobuster,
        )
        self.assertIn("| 04_isolation_forest |", testo_gobuster)
        self.assertIn("ritardo gobuster (s) media/mediana/p95", testo_gobuster)
        self.assertIn("«n.d.» = non applicabile", testo_gobuster)
        self.assertIn("IC di Poisson", testo_gobuster)
        self.assertNotIn("ritardo gobuster (s) media/mediana/p95 |\n| rilevatore", testo_gobuster)
        self.assertNotIn("budget", testo_gobuster.lower())
        for testo in (
            testo_difficolta,
            testo_famiglie,
            testo_challenge,
            testo_gobuster,
            testo_figura,
        ):
            self.assertNotRegex(testo, r"\bD\d{2}\b")
            self.assertNotIn("budget", testo.lower())
        self.assertNotIn("Table: Confronto", testo_figura)
        for chiave in (
            "tabella_valutazione",
            "tabella_precisione",
            "criteri_accettazione",
            "bootstrap_appaiato",
            "confronto_difficolta",
            "confronto_famiglie",
            "confronto_challenge",
            "confronto_gobuster",
            "confronto_figura",
            "allarmi_esempi",
        ):
            contenuto = Path(risultati[chiave]).read_text(encoding="utf-8")
            self.assertNotIn("budget", contenuto.lower())
        self.assertIn(
            "![Confronto con le soglie adottate: in alto i recall per difficoltà dei "
            "rilevatori 01_base, 02_char_distribution, 03_hybrid e "
            "04_isolation_forest; al centro i falsi incidenti/ora (totali) e in basso "
            "i mancati rilevamenti per difficoltà, con intervalli di confidenza al 95%]"
            "(results/confronto_punti_operativi.pdf){width=100%}",
            testo_figura,
        )
        self.assertNotIn("| parametro |", testo_figura)
        self.assertNotIn("| 95.00 |", testo_figura)
        # Determinismo tra esecuzioni: stesse metriche e tabelle.
        secondo = esegui_valutazione(self.config, self.root)
        self.assertEqual(
            risultati["metriche_test"], secondo["metriche_test"]
        )
        self.assertEqual(
            Path(risultati["confronto_difficolta"]).read_text(encoding="utf-8"),
            Path(secondo["confronto_difficolta"]).read_text(encoding="utf-8"),
        )
        output = io.StringIO()
        with redirect_stdout(output):
            stampa_criteri(risultati)
        self.assertIn("| hard |", output.getvalue())
        self.assertNotIn("macro", output.getvalue())

    def test_carica_contesto_unisce_log_e_registro(self) -> None:
        self._costruisci()
        contesto = carica_contesto("test", self.root, self.config)
        self.assertEqual(len(contesto.episodi), 8)
        self.assertEqual(len(contesto.richieste), 8)
        self.assertTrue(all(r.request_id for r in contesto.richieste))
        self.assertTrue(all(r.id_episodio for r in contesto.richieste))

    def _riscrivi_richieste(self, run: str, modifica: Any) -> None:
        percorso = self.root / "data" / f"registro_richieste_{run}.csv"
        with percorso.open(encoding="utf-8") as handle:
            righe = list(csv.DictReader(handle))
        righe = modifica(righe)
        with percorso.open("w", encoding="utf-8", newline="") as handle:
            scrittore = csv.DictWriter(handle, fieldnames=list(COLONNE_RICHIESTE))
            scrittore.writeheader()
            scrittore.writerows(righe)

    def test_ua_sconosciuto_nel_registro_richieste_errore(self) -> None:
        self._costruisci()

        def cambia_ua(righe: list[dict[str, str]]) -> list[dict[str, str]]:
            righe[0]["user_agent"] = "ua-strano"
            return righe

        self._riscrivi_richieste("test", cambia_ua)
        with self.assertRaisesRegex(ValueError, "UA"):
            carica_contesto("test", self.root, self.config)

    def test_registro_richieste_mancante_avviso(self) -> None:
        self._costruisci()
        self._riscrivi_richieste("test", lambda righe: righe[:-1])
        avvisi = io.StringIO()
        with redirect_stderr(avvisi):
            contesto = carica_contesto("test", self.root, self.config)
        self.assertIn("1 richieste mancanti, 0 extra", avvisi.getvalue())
        self.assertEqual(len(contesto.richieste), 8)

    def test_registro_richieste_extra_avviso(self) -> None:
        self._costruisci()

        def aggiungi_extra(righe: list[dict[str, str]]) -> list[dict[str, str]]:
            extra = dict(righe[0])
            extra["path"] = "/altro"
            return righe + [extra]

        self._riscrivi_richieste("test", aggiungi_extra)
        avvisi = io.StringIO()
        with redirect_stderr(avvisi):
            contesto = carica_contesto("test", self.root, self.config)
        self.assertIn("0 richieste mancanti, 1 extra", avvisi.getvalue())
        self.assertEqual(len(contesto.richieste), 8)
        self.assertTrue(all(r.path != "/altro" for r in contesto.richieste))

    def test_timestamp_registro_diverso_dal_log_pass(self) -> None:
        # Il registro può avere timestamp di secondo diverso dal log Nginx:
        # la verifica confronta solo le molteplicità (ip, metodo, path, UA).
        self._costruisci()

        def sposta_timestamp(righe: list[dict[str, str]]) -> list[dict[str, str]]:
            for riga in righe:
                istante = datetime.strptime(
                    riga["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ"
                )
                riga["timestamp_utc"] = self._stamp(istante + timedelta(seconds=3))
            return righe

        self._riscrivi_richieste("test", sposta_timestamp)
        contesto = carica_contesto("test", self.root, self.config)
        self.assertEqual(len(contesto.richieste), 8)

    def test_richieste_ripetute_stesso_secondo_passano(self) -> None:
        # Due richieste legittime identiche nello stesso secondo (retry ffuf/sqlmap)
        # sono valide se anche il registro ne conta due, con request_id distinti.
        self._costruisci()
        percorso = self.root / "data" / "test_nginx.log"
        righe_log = percorso.read_text(encoding="utf-8").splitlines()
        attacco = next(
            json.loads(riga)
            for riga in righe_log
            if "cyberai-attack/test/ep-facile" in riga
        )
        copia = dict(attacco)
        copia["request_id"] = f"{attacco['request_id']}-bis"
        righe_log.append(json.dumps(copia))
        self._scrivi_run("test", righe_log, timedelta(hours=1))

        def aggiungi_riga(righe: list[dict[str, str]]) -> list[dict[str, str]]:
            riga = next(
                r
                for r in righe
                if r["user_agent"] == "cyberai-attack/test/ep-facile"
            )
            return righe + [dict(riga)]

        self._riscrivi_richieste("test", aggiungi_riga)
        contesto = carica_contesto("test", self.root, self.config)
        self.assertEqual(len(contesto.richieste), 9)
        self.assertEqual(
            len(
                {
                    r.request_id
                    for r in contesto.richieste
                    if r.id_episodio == "ep-facile"
                }
            ),
            2,
        )

    def test_carica_contesto_preserva_query_nel_path(self) -> None:
        self._costruisci()
        contesto = carica_contesto("test", self.root, self.config)
        self.assertTrue(all("?q=" in richiesta.path for richiesta in contesto.richieste))

    def test_registro_richieste_query_diversa_avviso(self) -> None:
        self._costruisci()

        def cambia_query(righe: list[dict[str, str]]) -> list[dict[str, str]]:
            righe[0]["path"] = "/login?q=altra"
            return righe

        self._riscrivi_richieste("test", cambia_query)
        avvisi = io.StringIO()
        with redirect_stderr(avvisi):
            contesto = carica_contesto("test", self.root, self.config)
        self.assertIn("1 richieste mancanti, 1 extra", avvisi.getvalue())
        self.assertEqual(len(contesto.richieste), 8)
        self.assertTrue(all(r.path != "/login?q=altra" for r in contesto.richieste))

    def test_duplicato_artificiale_molteplicita_avviso(self) -> None:
        self._costruisci()
        self._riscrivi_richieste("test", lambda righe: righe + [dict(righe[0])])
        avvisi = io.StringIO()
        with redirect_stderr(avvisi):
            contesto = carica_contesto("test", self.root, self.config)
        self.assertIn("0 richieste mancanti, 1 extra", avvisi.getvalue())
        self.assertEqual(len(contesto.richieste), 8)


if __name__ == "__main__":
    unittest.main()
