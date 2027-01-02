#!/usr/bin/env python3
"""Controlli mirati su griglie, registro, metriche e CSV dello sweep."""
from __future__ import annotations

import csv
import importlib.util
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode

from src.esperimento.dataset import parse_duration
from src.esperimento.rilevatori import rilevatore_01_base as base
from src.esperimento.rilevatori import rilevatore_02_char_distribution as char_dist
from src.esperimento.rilevatori.comuni import Allarme
from src.esperimento.valutazione import sweep_parametri as sweep
from src.esperimento.valutazione.compatibilita import (
    carica_registro,
    falsi_allarmi_per_ora,
    recall_per_episodio,
    scegli_vincitore,
    valuta,
)
from src.esperimento.valutazione.dati import COLONNE_ATTACCO, ContestoRun
from src.esperimento.valutazione.metriche import (
    aggrega_run,
    metriche_per_tipo,
    valuta_run,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)

CONFIG_TEST: dict[str, str] = {
    "ATTACK_LOG_PATTERN": "registro_attacchi_<run>.csv",
    "DATA_DIR": "data",
    "LOG_FILE_PATTERN": "<run>_nginx.log",
    "MANIFEST_FILE_PATTERN": "run_<run>.json",
    "MAX_FA_PER_HOUR": "1.0",
    "BOOTSTRAP_ALPHA": "0.05",
    "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
    "INCIDENT_GAP_SEC": "300",
    "REQUEST_LOG_PATTERN": "registro_richieste_<run>.csv",
    "RESULTS_DIR": "results",
    "RUNS_TEST": "test1",
    "SCORE_DECIMAL_PLACES": "4",
    "SWEEP_BASE_MAD_K": "3,4",
    "BASE_MAD_K": "5",
    "BASE_VAL_PERCENTILE": "99.5",
    "WARMUP_DURATION_DEV": "2m",
    "WINDOW_SIZE_SEC": "60",
}

# Un'ora di run meno il warmup: è il denominatore usato per questi test.
ORE_NORMALI = (3600 - parse_duration(CONFIG_TEST["WARMUP_DURATION_DEV"])) / 3600


def scrivi_contesto(
    root: Path, *, secondi: int = 3600, run: str = "test1"
) -> None:
    """Crea config, manifest e registro sintetici sotto una root temporanea."""
    (root / "config").mkdir(exist_ok=True)
    (root / "config" / "config.env").write_text(
        "\n".join(f"{chiave}={valore}" for chiave, valore in CONFIG_TEST.items()) + "\n",
        encoding="utf-8",
    )
    (root / "results").mkdir(exist_ok=True)
    (root / "results" / f"run_{run}.json").write_text(
        json.dumps(
            {
                "start_run_utc": "2026-01-01T00:00:00Z",
                "end_run_utc": (BASE + timedelta(seconds=secondi))
                .isoformat()
                .replace("+00:00", "Z"),
                "profile": "dev",
            }
        ),
        encoding="utf-8",
    )
    (root / "data").mkdir(exist_ok=True)
    base_riga = {colonna: "" for colonna in COLONNE_ATTACCO}
    righe = [
        {
            **base_riga,
            "id_episodio": "ep-1",
            "inizio_utc": "2026-01-01T00:01:40Z",
            "fine_utc": "2026-01-01T00:03:20Z",
            "ip_attaccante": "10.55.2.10",
            "famiglia": "injection",
            "difficolta": "facile",
            "user_agent": f"cyberai-attack/{run}/ep-1",
        },
        {
            **base_riga,
            "id_episodio": "ep-2",
            "inizio_utc": "2026-01-01T00:05:00Z",
            "fine_utc": "2026-01-01T00:06:40Z",
            "ip_attaccante": "8.8.8.8",
            "famiglia": "scanning/rate",
            "difficolta": "media",
            "user_agent": f"cyberai-attack/{run}/ep-2",
        },
        {
            **base_riga,
            "id_episodio": "ep-3",
            "inizio_utc": "2026-01-01T00:10:00Z",
            "fine_utc": "2026-01-01T00:11:40Z",
            "ip_attaccante": "10.55.2.30",
            "strumento": "challenges",
            "categoria_owasp": "A03",
            "famiglia": "esecuzione",
            "difficolta": "challenge",
            "user_agent": f"cyberai-attack/{run}/ep-3",
        },
    ]
    with (root / "data" / f"registro_attacchi_{run}.csv").open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        scrittore = csv.DictWriter(
            handle, fieldnames=list(COLONNE_ATTACCO)
        )
        scrittore.writeheader()
        scrittore.writerows(righe)

def contesto_test(
    root: Path, eventi_test: list[dict[str, Any]], *, run: str = "test1"
) -> ContestoRun:
    """Contesto di test completo in memoria, coerente con la fixture sintetica."""
    manifest = json.loads(
        (root / "results" / f"run_{run}.json").read_text(encoding="utf-8")
    )
    return ContestoRun(
        run=run,
        eventi=eventi_test,
        manifest=manifest,
        ore=ORE_NORMALI,
        episodi=carica_registro(root),
        richieste=[],
    )


def allarme(
    secondi: int,
    ip: str,
    *,
    finestra_start: datetime | None = None,
    finestra_end: datetime | None = None,
) -> Allarme:
    """Allarme sintetico con il formato unico di `rilevatori.comuni.Allarme`."""
    return Allarme(
        tentativo="01_base",
        granularita="finestra" if finestra_start else "richiesta",
        timestamp_utc=BASE + timedelta(seconds=secondi),
        ip=ip,
        request_id=f"r-{secondi}",
        score=1.0,
        features={},
        valori_normali={},
        finestra_start=finestra_start,
        finestra_end=finestra_end,
    )


def evento(secondi: int, request_id: str, path: str = "/a") -> dict[str, Any]:
    """Evento sintetico in memoria, senza leggere alcun file sotto data/."""
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondi),
        "ip": "1.1.1.1",
        "user_agent": "Mozilla/5.0",
        "request_id": request_id,
        "method": "GET",
        "raw_uri": path + "?" + urlencode([("q", "abc")]),
        "path": path,
        "query": "q=abc",
        "query_pairs": [("q", "abc")],
        "body": "",
        "body_truncated": False,
        "body_pairs": [],
        "percent_encoded_bytes": 0,
        "status": 200,
        "bytes_sent": 100,
        "request_time": 0.1,
    }


class TestSweepParametri(unittest.TestCase):
    def test_parsing_griglie(self) -> None:
        self.assertEqual(sweep.parse_griglia("3, 4,5"), ["3", "4", "5"])
        with self.assertRaises(ValueError):
            sweep.parse_griglia("  , ")

    def test_carica_registro_csv_temporaneo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            episodi = carica_registro(root)
            self.assertEqual(len(episodi), 3)
            self.assertEqual(episodi[0]["ip_attaccante"], "10.55.2.10")
            self.assertEqual(episodi[1]["inizio_utc"], "2026-01-01T00:05:00Z")
            self.assertEqual(episodi[2]["strumento"], "challenges")

    def test_metriche_casi_noti(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            allarmi = [
                allarme(150, "10.55.2.10"),  # episodio 1, IP del pool
                allarme(160, "10.55.2.50"),  # prefisso, stesso episodio
                allarme(250, "1.1.1.1"),  # traffico normale: falso allarme
                allarme(350, "9.9.9.9"),  # dentro episodio 2 ma IP estraneo
            ]
            self.assertAlmostEqual(
                falsi_allarmi_per_ora(allarmi, CONFIG_TEST, root), 3.0 / ORE_NORMALI
            )
            self.assertAlmostEqual(
                recall_per_episodio(
                    allarmi, carica_registro(root), CONFIG_TEST
                ),
                0.5,
            )
            self.assertEqual(
                valuta(allarmi, CONFIG_TEST, root),
                {
                    "falsi_allarmi_ora": 3.0 / ORE_NORMALI,
                    "recall_episodio": 0.5,
                },
            )
            # L'uguaglianza esatta con l'IP dell'episodio rileva anche il secondo.
            allarmi.append(allarme(355, "8.8.8.8"))
            self.assertAlmostEqual(
                valuta(allarmi, CONFIG_TEST, root)["recall_episodio"], 1.0
            )

    def test_denominatore_esclude_warmup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)  # run di 1h, profilo dev, warmup di 2m
            self.assertAlmostEqual(ORE_NORMALI * 60, 58.0)
            self.assertAlmostEqual(
                falsi_allarmi_per_ora(
                    [allarme(150, "1.1.1.1")], CONFIG_TEST, root
                ),
                1.0 / ORE_NORMALI,
            )

    def test_senza_entro_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            allarmi = [allarme(150, "1.1.1.1")]
            risultato = valuta(allarmi, CONFIG_TEST, root)
            self.assertNotIn("entro_budget", risultato)
            largo = dict(CONFIG_TEST, MAX_FA_PER_HOUR="2.0")
            self.assertEqual(valuta(allarmi, largo, root), risultato)

    def test_scegli_vincitore(self) -> None:
        config = dict(CONFIG_TEST)
        self.assertIsNone(scegli_vincitore({}, config))
        # Senza limite decide solo il recall: in parità vince il FA/ora più basso
        risultati = {
            "R1": {
                "falsi_allarmi_ora": 0.2,
                "recall_episodio": 0.6,
            },
            "02_char_distribution": {
                "falsi_allarmi_ora": 0.9,
                "recall_episodio": 0.9,
            },
        }
        self.assertEqual(scegli_vincitore(risultati, config), "02_char_distribution")
        # Spareggio su ritardo minore, poi spiegabilità presente.
        pareggio = {
            "R2": {
                "falsi_allarmi_ora": 0.1,
                "recall_episodio": 0.9,
                "ritardo": 60.0,
                "spiegabilita": True,
            },
            "R3": {
                "falsi_allarmi_ora": 0.1,
                "recall_episodio": 0.9,
                "ritardo": 30.0,
                "spiegabilita": True,
            },
            "R4": {
                "falsi_allarmi_ora": 0.1,
                "recall_episodio": 0.9,
                "ritardo": 30.0,
                "spiegabilita": False,
            },
        }
        self.assertEqual(scegli_vincitore(pareggio, config), "R3")
        # Senza budget decide solo il recall: in parità vince il FA/ora più basso
        # non entra nella scelta, quindi X con recall 1.0 batte Y con recall 0.1.
        fuori = {
            "X": {
                "falsi_allarmi_ora": 3.0,
                "recall_episodio": 1.0,
            },
            "Y": {
                "falsi_allarmi_ora": 1.5,
                "recall_episodio": 0.1,
            },
        }
        self.assertEqual(scegli_vincitore(fuori, config), "X")

    def test_recall_sovrapposizione_finestre(self) -> None:
        ora = 10 * 3600  # 10:00:00 UTC in secondi da BASE
        episodi = [
            {
                "inizio_utc": "2026-01-01T10:00:50Z",
                "fine_utc": "2026-01-01T10:00:55Z",
                "ip_attaccante": "10.55.2.10",
            }
        ]
        # Finestra [10:00:00, 10:01:00): contiene l'episodio, anche se w_end è fuori.
        sovrapposta = allarme(
            ora + 60,
            "10.55.2.10",
            finestra_start=BASE + timedelta(seconds=ora),
            finestra_end=BASE + timedelta(seconds=ora + 60),
        )
        self.assertEqual(
            recall_per_episodio([sovrapposta], episodi, CONFIG_TEST), 1.0
        )
        # Finestra [10:02:00, 10:03:00): nessuna sovrapposizione.
        successiva = allarme(
            ora + 180,
            "10.55.2.10",
            finestra_start=BASE + timedelta(seconds=ora + 120),
            finestra_end=BASE + timedelta(seconds=ora + 180),
        )
        self.assertEqual(
            recall_per_episodio([successiva], episodi, CONFIG_TEST), 0.0
        )
        # 01_base/02_char_distribution restano puntuali: w_end 10:01:00 non rileva, 10:00:52 sì.
        self.assertEqual(
            recall_per_episodio(
                [allarme(ora + 60, "10.55.2.10")], episodi, CONFIG_TEST
            ),
            0.0,
        )
        self.assertEqual(
            recall_per_episodio(
                [allarme(ora + 52, "10.55.2.10")], episodi, CONFIG_TEST
            ),
            1.0,
        )

    def test_recall_ip_esatto(self) -> None:
        """Senza prefissi IP: conta solo l'IP esatto dell'episodio."""
        episodi = [
            {
                "inizio_utc": "2026-01-01T10:00:50Z",
                "fine_utc": "2026-01-01T10:00:55Z",
                "ip_attaccante": "10.55.2.10",
            }
        ]
        ora = 10 * 3600
        vicino = allarme(
            ora + 52,
            "10.55.2.99",  # stesso prefisso, IP diverso
            finestra_start=BASE + timedelta(seconds=ora),
            finestra_end=BASE + timedelta(seconds=ora + 60),
        )
        self.assertEqual(
            recall_per_episodio([vicino], episodi, CONFIG_TEST), 0.0
        )
        esatto = allarme(
            ora + 52,
            "10.55.2.10",
            finestra_start=BASE + timedelta(seconds=ora),
            finestra_end=BASE + timedelta(seconds=ora + 60),
        )
        self.assertEqual(
            recall_per_episodio([esatto], episodi, CONFIG_TEST), 1.0
        )
        with self.assertRaises(ValueError):
            recall_per_episodio([esatto], [], CONFIG_TEST)

    def test_durata_zero_errore_esplicito(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root, secondi=0)
            with self.assertRaisesRegex(ValueError, "durata non positiva"):
                falsi_allarmi_per_ora([], CONFIG_TEST, root)

    def test_sweep_usa_run_configurate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = dict(CONFIG_TEST)
            config["RUNS_TEST"] = "test1,test2"
            config["SWEEP_BASE_MAD_K"] = "3"
            scrivi_contesto(root, run="test1")
            scrivi_contesto(root, run="test2")
            train = [evento(i * 5, f"tr-{i}") for i in range(12)]
            val = [evento(100 + i * 5, f"va-{i}") for i in range(8)]
            test_per_run = {
                "test1": contesto_test(
                    root,
                    [evento(200 + i * 5, f"te1-{i}") for i in range(4)],
                    run="test1",
                ),
                "test2": contesto_test(
                    root,
                    [evento(200 + i * 5, f"te2-{i}") for i in range(4)],
                    run="test2",
                ),
            }
            with (
                patch.object(
                    sweep, "valuta_run", wraps=sweep.valuta_run
                ) as valuta_spia,
                patch.object(sweep, "disegna_grafico"),
            ):
                sweep.esegui_sweep(
                    config,
                    train,
                    val,
                    test_per_run,
                    root,
                    coppie=((base, "BASE_MAD_K"),),
                )
            runs_chiamate = [call.args[1].run for call in valuta_spia.call_args_list]
            self.assertEqual(runs_chiamate, ["test1", "test2"])
            self.assertNotIn("test", runs_chiamate)

    def test_sweep_scrive_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            train = [evento(i * 5, f"tr-{i}") for i in range(12)]
            val = [evento(100 + i * 5, f"va-{i}") for i in range(8)]
            test = [evento(200 + i * 5, f"te-{i}") for i in range(4)]
            contesto = contesto_test(root, test)
            atteso = []
            for valore in sweep.parse_griglia(CONFIG_TEST["SWEEP_BASE_MAD_K"]):
                configurazione = dict(CONFIG_TEST)
                configurazione["BASE_MAD_K"] = valore
                allarmi = base.rileva(train, val, test, configurazione)
                metriche_run = aggrega_run(
                    [valuta_run(allarmi, contesto, configurazione)], configurazione
                )
                metriche = metriche_per_tipo(
                    metriche_run, "matrice", configurazione
                )
                tier = metriche["recall_tier"]
                atteso.append(
                    [
                        "BASE_MAD_K",
                        valore,
                        str(metriche["falsi_allarmi_ora"]),
                        str(metriche["falsi_incidenti_ora"]),
                        str(metriche["recall_episodio"]),
                        *(str(tier[nome]) if nome in tier else "" for nome in (
                            "facile",
                            "media",
                            "difficile",
                        )),
                    ]
                )
            with patch.object(sweep, "disegna_grafico") as disegna:
                sweep.esegui_sweep(
                    CONFIG_TEST,
                    train,
                    val,
                    contesto,
                    root,
                    coppie=((base, "BASE_MAD_K"),),
                )
            nome = "sweep_rilevatore_01_base_BASE_MAD_K"
            percorso = root / "results" / f"{nome}.csv"
            with percorso.open(encoding="utf-8", newline="") as handle:
                righe = list(csv.reader(handle))
            self.assertEqual(
                righe[0],
                [
                    "parametro",
                    "valore",
                    "falsi_allarmi_ora",
                    "falsi_incidenti_ora",
                    "recall_episodio",
                    "recall_facile",
                    "recall_media",
                    "recall_difficile",
                ],
            )
            self.assertEqual(righe[1:], atteso)
            disegna.assert_called_once()
            self.assertEqual(disegna.call_args.args[0], root / "results" / f"{nome}.pdf")

    def test_sweep_punto_operativo_ricalibra_e_scrive_tabella(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = dict(CONFIG_TEST)
            config["SWEEP_MAX_FALSE_INCIDENTS_PER_HOUR"] = "0.5,5"
            config["CHAR_DISTRIBUTION_VAL_PERCENTILE"] = "99.5"
            config["CHAR_DISTRIBUTION_SMOOTHING_ALPHA"] = "1e-3"
            scrivi_contesto(root)
            train = [evento(i * 5, f"tr-{i}") for i in range(12)]
            val = [evento(100 + i * 5, f"va-{i}") for i in range(8)]
            test = [evento(200 + i * 5, f"te-{i}") for i in range(4)]
            contesto = contesto_test(root, test)
            cal_context = ContestoRun(
                run="cal",
                eventi=val,
                manifest={},
                ore=1.0,
                episodi=[],
                richieste=[],
            )
            with (
                patch.object(
                    sweep, "prepara_rilevatore", wraps=sweep.prepara_rilevatore
                ) as prepara,
                patch.object(
                    sweep, "valuta_run", wraps=sweep.valuta_run
                ) as valuta_spia,
                patch.object(sweep, "disegna_grafico"),
            ):
                sweep.esegui_sweep(
                    config,
                    train,
                    val,
                    contesto,
                    root,
                    coppie=((char_dist, "MAX_FALSE_INCIDENTS_PER_HOUR"),),
                    cal_context=cal_context,
                )
            self.assertEqual(prepara.call_count, 2)
            contesti_valutati = [
                call.args[1] for call in valuta_spia.call_args_list
            ]
            self.assertTrue(
                all(c.manifest and c.episodi and c.eventi for c in contesti_valutati)
            )
            percorso_csv = (
                root
                / "results"
                / "sweep_rilevatore_02_char_distribution_"
                "MAX_FALSE_INCIDENTS_PER_HOUR.csv"
            )
            with percorso_csv.open(encoding="utf-8", newline="") as handle:
                righe = list(csv.DictReader(handle))
            self.assertEqual([riga["valore"] for riga in righe], ["0.5", "5"])
            self.assertEqual(righe[0]["parametro"], "MAX_FALSE_INCIDENTS_PER_HOUR")
            testo = (root / "results" / "sweep_punti_operativi.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("| rilevatore | obiettivo falsi incidenti/ora |", testo)
            self.assertIn("| 02 | 0.5 |", testo)
            self.assertIn("| 02 | 5 |", testo)

    def test_sweep_punto_operativo_richiede_cal_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = dict(CONFIG_TEST)
            config["SWEEP_MAX_FALSE_INCIDENTS_PER_HOUR"] = "1"
            scrivi_contesto(root)
            eventi = [evento(i * 5, f"e-{i}") for i in range(4)]
            contesto = contesto_test(root, eventi)
            with self.assertRaisesRegex(ValueError, "cal_context"):
                sweep.esegui_sweep(
                    config,
                    eventi,
                    eventi,
                    contesto,
                    root,
                    coppie=((char_dist, "MAX_FALSE_INCIDENTS_PER_HOUR"),),
                )

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib") is not None,
        "matplotlib non installato in locale",
    )
    def test_disegna_grafico(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            percorso = Path(tmp) / "sweep.pdf"
            righe = [
                sweep.RigaSweep("BASE_MAD_K", "3", 2.0, 1.0, 0.5, 0.5, 0.4, None),
                sweep.RigaSweep("BASE_MAD_K", "4", 1.0, 0.5, 1.0, 1.0, 1.0, 1.0),
            ]
            sweep.disegna_grafico(percorso, "BASE_MAD_K", righe)
            self.assertTrue(percorso.is_file())
            contenuto = percorso.read_bytes()
            self.assertTrue(contenuto.startswith(b"%PDF"))
            self.assertNotIn(b"/Subtype /Image", contenuto)


if __name__ == "__main__":
    unittest.main()
