#!/usr/bin/env python3
"""Controlli sull'esperimento offline di elusione (rotazione IP e diluizione)."""
from __future__ import annotations

import csv
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.esperimento.dataset import load_config
from src.esperimento.rilevatori import enumerazione, progressione
from src.esperimento.rilevatori import (
    rilevatore_02_char_distribution as char_distribution,
)
from src.esperimento.rilevatori import rilevatore_03_hybrid as hybrid
from src.esperimento.rilevatori.comuni import calibra_soglia, filtra_candidati
from src.esperimento.valutazione import elusione
from src.esperimento.valutazione.dati import (
    COLONNE_ATTACCO,
    COLONNE_RICHIESTE,
    ContestoRun,
    RichiestaAttacco,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)
REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG = load_config(REPO_ROOT / "config" / "config.env")
CONFIG.update(
    {
        "WINDOW_SIZE_SEC": "60",
        "PROGRESSIONE_SESSION_GAP_SEC": "300",
        "PROGRESSIONE_MIN_INTERIOR": "3",
        "RATE_HISTORY_WINDOWS": "10",
    }
)
IP_ATTACCO = "10.55.2.10"
UA_ATTACCO = "cyberai-attack/test/ep1"


def _evento(
    sec: int,
    request_id: str,
    ip: str,
    path: str,
    *,
    user_agent: str = "Mozilla/5.0",
    query_pairs: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    coppie = query_pairs or []
    query = "&".join(f"{k}={v}" for k, v in coppie)
    return {
        "timestamp_utc": BASE + timedelta(seconds=sec),
        "request_id": request_id,
        "ip": ip,
        "user_agent": user_agent,
        "method": "GET",
        "path": path,
        "raw_uri": path + ("?" + query if query else ""),
        "query_pairs": coppie,
        "body_pairs": [],
        "body": "",
        "status": 200,
    }


def _contesto(
    eventi: list[dict[str, Any]],
    richieste: list[RichiestaAttacco],
    episodi: list[dict[str, str]],
    run: str = "test",
) -> ContestoRun:
    return ContestoRun(
        run=run,
        eventi=eventi,
        manifest={"profile": "dev"},
        ore=1.0,
        episodi=episodi,
        richieste=richieste,
    )


def _contesto_attacco() -> ContestoRun:
    """Storia normale dello stesso IP + raffica d'attacco in una finestra."""
    eventi = [
        _evento(0, "storia-0", IP_ATTACCO, "/login"),
        _evento(60, "storia-60", IP_ATTACCO, "/login"),
    ]
    richieste: list[RichiestaAttacco] = []
    for i in range(6):
        rid = f"att-{i}"
        evento = _evento(
            120 + i,
            rid,
            IP_ATTACCO,
            f"/api/Products/{i + 1}",
            user_agent=UA_ATTACCO,
        )
        eventi.append(evento)
        richieste.append(
            RichiestaAttacco(
                id_episodio="ep1",
                timestamp_utc=evento["timestamp_utc"],
                ip=IP_ATTACCO,
                path=evento["raw_uri"],
                request_id=rid,
            )
        )
    episodi = [
        {
            "id_episodio": "ep1",
            "inizio_utc": (BASE + timedelta(seconds=120)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "fine_utc": (BASE + timedelta(seconds=126)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "ip_attaccante": IP_ATTACCO,
            "user_agent": UA_ATTACCO,
            "difficolta": "facile",
            "famiglia": "test",
            "categoria_owasp": "A01",
            "strumento": "requests",
            "tipo_attacco": "test",
            "bersaglio": "/api",
        }
    ]
    return _contesto(eventi, richieste, episodi)


def _tasso_att(contesto: ContestoRun, request_id: str) -> float:
    return float(hybrid._valori_rate(contesto.eventi, 60, CONFIG)[request_id])


class TrasformazioniTest(unittest.TestCase):
    def test_rotazione_ip_spezza_rate_progressione_enumerazione(self) -> None:
        base = _contesto_attacco()
        ruotato = elusione.ruota_ip(base, CONFIG)

        # Nessun IP d'attacco resta uguale e i nuovi IP non coincidono con il pool Locust.
        ip_base = {e["ip"] for e in base.eventi if e["user_agent"] == UA_ATTACCO}
        ip_ruotati = {e["ip"] for e in ruotato.eventi if e["user_agent"] == UA_ATTACCO}
        self.assertEqual(ip_base, {IP_ATTACCO})
        self.assertGreater(len(ip_ruotati), 1)
        self.assertTrue(all(ip.startswith("198.18.0.") for ip in ip_ruotati))

        rate_base = max(_tasso_att(base, f"att-{i}") for i in range(6))
        rate_ruotato = max(_tasso_att(ruotato, f"att-{i}") for i in range(6))
        self.assertGreater(rate_base, 0.0)
        self.assertEqual(rate_ruotato, 0.0)

        prog_base = max(
            voce["secondi_in_ingresso"]
            for voce in progressione.punteggi_progressione(
                base.eventi, set(), CONFIG
            ).values()
        )
        prog_ruotato = max(
            voce["secondi_in_ingresso"]
            for voce in progressione.punteggi_progressione(
                ruotato.eventi, set(), CONFIG
            ).values()
        )
        self.assertLess(prog_ruotato, prog_base)

        enum_base = max(
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                base.eventi, set(), CONFIG
            ).values()
        )
        enum_ruotato = max(
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                ruotato.eventi, set(), CONFIG
            ).values()
        )
        self.assertLess(enum_ruotato, enum_base)

    def test_diluizione_riduce_rate_e_componenti_a_finestra(self) -> None:
        base = _contesto_attacco()
        diluito = elusione.diluisci_tempo(base, CONFIG)

        finestre_base = {
            (e["timestamp_utc"] - BASE).total_seconds() // 60
            for e in base.eventi
            if e["user_agent"] == UA_ATTACCO
        }
        finestre_diluito = {
            (e["timestamp_utc"] - BASE).total_seconds() // 60
            for e in diluito.eventi
            if e["user_agent"] == UA_ATTACCO
        }
        self.assertEqual(len(finestre_base), 1)
        self.assertGreaterEqual(len(finestre_diluito), 3)

        rate_base = max(_tasso_att(base, f"att-{i}") for i in range(6))
        rate_diluito = max(_tasso_att(diluito, f"att-{i}") for i in range(6))
        self.assertLess(rate_diluito, rate_base)

        enum_base = max(
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                base.eventi, set(), CONFIG
            ).values()
        )
        enum_diluito = max(
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                diluito.eventi, set(), CONFIG
            ).values()
        )
        self.assertLess(enum_diluito, enum_base)

    def test_payload_per_richiesta_resta_rilevato_dopo_le_trasformazioni(self) -> None:
        train = [
            _evento(
                i,
                f"tr-{i}",
                "10.55.1.1",
                "/search",
                query_pairs=[("q", "abc")],
            )
            for i in range(20)
        ]
        val = [
            _evento(
                100 + i,
                f"va-{i}",
                "10.55.1.2",
                "/search",
                query_pairs=[("q", "abc")],
            )
            for i in range(20)
        ]
        attacco = _evento(
            200,
            "att-payload",
            IP_ATTACCO,
            "/search",
            user_agent=UA_ATTACCO,
            query_pairs=[("q", "' OR 1=1--")],
        )
        richiesta = RichiestaAttacco(
            id_episodio="ep1",
            timestamp_utc=attacco["timestamp_utc"],
            ip=IP_ATTACCO,
            path=attacco["raw_uri"],
            request_id="att-payload",
        )
        episodi = [
            {
                "id_episodio": "ep1",
                "inizio_utc": (BASE + timedelta(seconds=200)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "fine_utc": (BASE + timedelta(seconds=201)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "ip_attaccante": IP_ATTACCO,
                "user_agent": UA_ATTACCO,
                "difficolta": "facile",
                "famiglia": "test",
                "categoria_owasp": "A03",
                "strumento": "requests",
                "tipo_attacco": "test",
                "bersaglio": "/search",
            }
        ]
        contesto = _contesto([attacco], [richiesta], episodi)
        allarmi_cal, stato = char_distribution.prepara_punteggi(
            train, val, CONFIG
        )
        soglia = calibra_soglia([a.score for a in allarmi_cal], 99.5)
        atteso: float | None = None
        for nome, eluso in (
            ("baseline", contesto),
            ("rotazione", elusione.ruota_ip(contesto, CONFIG)),
            ("diluizione", elusione.diluisci_tempo(contesto, CONFIG)),
        ):
            with self.subTest(scenario=nome):
                allarmi = char_distribution.punteggi_test(
                    stato, eluso.eventi, CONFIG
                )
                rilevati = filtra_candidati(allarmi, soglia)
                con_attacco = [
                    a for a in rilevati if a.request_id == "att-payload"
                ]
                self.assertTrue(con_attacco, "payload atteso sopra soglia")
                score = con_attacco[0].score
                if atteso is None:
                    atteso = score
                self.assertEqual(score, atteso)


class ReportTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        self.cfg = dict(CONFIG)
        self.cfg.update(
            {
                "RUNS_TRAIN": "train",
                "RUNS_CAL": "cal1,cal2",
                "RUNS_TEST": "test",
                "DATA_DIR": "data",
                "RESULTS_DIR": "results",
                "LOG_FILE_PATTERN": "<run>_nginx.log",
                "MANIFEST_FILE_PATTERN": "run_<run>.json",
                "ATTACK_LOG_PATTERN": "registro_attacchi_<run>.csv",
                "REQUEST_LOG_PATTERN": "registro_richieste_<run>.csv",
            }
        )
        self._scrivi_fixture()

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
        ordinate = sorted(
            righe, key=lambda riga: json.loads(riga)["timestamp"]
        )
        (self.root / "data" / f"{run}_nginx.log").write_text(
            "\n".join(ordinate) + "\n", encoding="utf-8"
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
        for chiave, colonne, righe in (
            ("ATTACK_LOG_PATTERN", COLONNE_ATTACCO, episodi),
            ("REQUEST_LOG_PATTERN", COLONNE_RICHIESTE, richieste),
        ):
            percorso = self.root / "data" / self.cfg[chiave].replace("<run>", run)
            with percorso.open("w", encoding="utf-8", newline="") as handle:
                scrittore = csv.DictWriter(handle, fieldnames=list(colonne))
                scrittore.writeheader()
                scrittore.writerows(righe)

    def _normali(self, run: str) -> list[str]:
        righe = []
        for i in range(60):
            ts = BASE + timedelta(seconds=20 + i * 50)
            ip = f"10.55.1.{1 + i % 2}"
            uri = "/login" if i % 2 else f"/api/Products/{i % 5 + 1}"
            righe.append(self._linea(ts, f"{run}-n-{i}", ip, "Mozilla/5.0", uri))
        return righe

    def _scrivi_fixture(self) -> None:
        # train/cal non hanno registro attacchi: la pipeline di elusione legge solo i log.
        for run in ("train", "cal1", "cal2"):
            self._scrivi_run(run, self._normali(run), timedelta(hours=1))

        righe = self._normali("test")
        episodi: list[dict[str, str]] = []
        richieste: list[dict[str, str]] = []
        for ep_i in range(2):
            inizio = 1200 + ep_i * 300
            id_ep = f"ep{ep_i + 1}"
            ua = f"cyberai-attack/test/{id_ep}"
            episodi.append(
                {
                    "id_episodio": id_ep,
                    "inizio_utc": self._stamp(BASE + timedelta(seconds=inizio)),
                    "fine_utc": self._stamp(
                        BASE + timedelta(seconds=inizio + 6)
                    ),
                    "ip_attaccante": IP_ATTACCO,
                    "strumento": "requests",
                    "tipo_attacco": "test",
                    "categoria_owasp": "A03",
                    "bersaglio": "/search",
                    "famiglia": "esecuzione",
                    "difficolta": "facile",
                    "user_agent": ua,
                }
            )
            for j in range(6):
                ts = BASE + timedelta(seconds=inizio + j)
                uri = "/search?q=%27" if j % 2 == 0 else f"/api/Products/{j + 10}"
                rid = f"test-{id_ep}-{j}"
                righe.append(self._linea(ts, rid, IP_ATTACCO, ua, uri))
                richieste.append(
                    {
                        "timestamp_utc": self._stamp(ts),
                        "ip": IP_ATTACCO,
                        "metodo": "GET",
                        "path": uri,
                        "user_agent": ua,
                    }
                )
        self._scrivi_run("test", righe, timedelta(hours=1))
        self._scrivi_registri("test", episodi, richieste)

        # Episodio challenge nella stessa run: entra nel matching dei falsi ma
        # non nel recall dell'elusione, che misura la matrice.
        id_ch = "challenge-injection-1"
        ua_ch = f"cyberai-attack/test/{id_ch}"
        ts_ch = BASE + timedelta(seconds=1806)
        episodi.append(
            {
                "id_episodio": id_ch,
                "inizio_utc": self._stamp(BASE + timedelta(seconds=1800)),
                "fine_utc": self._stamp(BASE + timedelta(seconds=1806)),
                "ip_attaccante": IP_ATTACCO,
                "strumento": "challenges",
                "tipo_attacco": "test",
                "categoria_owasp": "A03",
                "bersaglio": "/search",
                "famiglia": "injection",
                "difficolta": "challenge",
                "user_agent": ua_ch,
            }
        )
        righe.append(
            self._linea(ts_ch, "test-challenge-1", IP_ATTACCO, ua_ch, "/search?q=%27")
        )
        richieste.append(
            {
                "timestamp_utc": self._stamp(ts_ch),
                "ip": IP_ATTACCO,
                "metodo": "GET",
                "path": "/search?q=%27",
                "user_agent": ua_ch,
            }
        )
        self._scrivi_run("test", righe, timedelta(hours=1))
        self._scrivi_registri("test", episodi, richieste)

    def test_train_cal_senza_registro_attacchi_e_cal_multiple(self) -> None:
        self.assertFalse(
            (self.root / "data" / "registro_attacchi_train.csv").exists()
        )
        self.assertFalse(
            (self.root / "data" / "registro_attacchi_cal1.csv").exists()
        )
        self.assertFalse(
            (self.root / "data" / "registro_attacchi_cal2.csv").exists()
        )
        train, cal, contesto = elusione.prepara_train_cal(self.cfg, self.root)
        self.assertEqual(len(train), 60)
        self.assertEqual(len(cal), 120)
        self.assertEqual(contesto.run, "cal1,cal2")
        ore_attese = (
            2.0
            * (timedelta(hours=1) - timedelta(seconds=10)).total_seconds()
            / 3600.0
        )
        self.assertAlmostEqual(contesto.ore, ore_attese)

    def test_helper_condiviso_con_valutazione(self) -> None:
        from src.esperimento.valutazione import esecuzione, spiega

        self.assertIs(elusione.prepara_train_cal, esecuzione.prepara_train_cal)
        self.assertIs(elusione.prepara_rilevatore, esecuzione.prepara_rilevatore)
        self.assertIs(spiega.prepara_train_cal, esecuzione.prepara_train_cal)
        self.assertIs(spiega.prepara_rilevatore, esecuzione.prepara_rilevatore)

    def test_report_deterministico_e_con_componenti(self) -> None:
        primo = elusione.esegui_elusione(self.cfg, self.root)
        testo_primo = Path(primo["report"]).read_text(encoding="utf-8")
        secondo = elusione.esegui_elusione(self.cfg, self.root)
        testo_secondo = Path(secondo["report"]).read_text(encoding="utf-8")

        self.assertEqual(Path(primo["report"]).parent, self.root / "results")
        self.assertEqual(Path(primo["report"]).name, "elusione.md")
        self.assertEqual(testo_primo, testo_secondo)
        self.assertNotIn("##", testo_primo)
        self.assertNotIn("Docker", testo_primo)
        self.assertNotIn(r"\begin{tabulary}", testo_primo)
        self.assertNotIn("Δ = scenario − originale", testo_primo)
        self.assertIn(r"\begin{figure}[H]", testo_primo)
        self.assertIn(r"\includegraphics[width=\linewidth]{results/elusione_recall.pdf}", testo_primo)
        self.assertIn(
            r"\includegraphics[width=\linewidth]{results/elusione_falsi_incidenti.pdf}",
            testo_primo,
        )
        self.assertEqual(testo_primo.count(r"{0.49\linewidth}"), 2)
        self.assertIn("normalizzato al proprio massimo", testo_primo)
        for chiave in ("radar_recall", "radar_falsi"):
            percorso_radar = Path(primo[chiave])
            self.assertTrue(percorso_radar.is_file())
            self.assertTrue(percorso_radar.read_bytes().startswith(b"%PDF-"))
        self.assertNotIn("baseline", testo_primo.lower())
        for scenario in elusione.SCENARI:
            self.assertIn(scenario.split("_")[0], testo_primo)
        for componente in elusione.COMPONENTI_REPORT:
            self.assertIn(componente, testo_primo)
        self.assertIn("offuscamento", testo_primo)
        self.assertIn("04_isolation_forest", testo_primo)
        # Solo i 2 episodi matrice contano nel recall: il challenge resta fuori.
        riga_03 = next(
            riga
            for riga in primo["righe"]
            if riga["scenario"] == "originale"
            and riga["rilevatore"] == "03_hybrid"
            and riga["componente"] == "-"
        )
        self.assertEqual(riga_03["metriche"]["episodi_rilevati"], 2)
        self.assertEqual(riga_03["metriche"]["episodi_totali"], 2)

    def test_sintesi_qualitativa_senza_valori_numerici(self) -> None:
        dati = {
            ("03_hybrid", "-"): (0.90, 1.00, 0.80),
            ("03_hybrid", "payload"): (0.50, 0.50, 0.50),
            ("03_hybrid", "rate"): (0.30, 0.20, 0.10),
            ("03_hybrid", "progressione"): (0.00, 0.90, 0.01),
            ("03_hybrid", "enumerazione"): (0.40, 0.20, 0.10),
            ("01_base", "-"): (0.30, 0.30, 0.30),
            ("02_char_distribution", "payload"): (0.50, 0.50, 0.50),
            ("04_isolation_forest", "-"): (0.60, 0.70, 0.50),
        }
        righe = []
        for (nome, componente), valori in dati.items():
            for scenario, valore in zip(elusione.SCENARI, valori):
                righe.append(
                    {
                        "scenario": scenario,
                        "rilevatore": nome,
                        "componente": componente,
                        "metriche": {
                            "recall_episodio": valore,
                            "falsi_incidenti_ora": 1.0,
                        },
                    }
                )
        testo = elusione._sintesi_elusione(righe)
        self.assertIn("Tra i componenti di `03_hybrid`", testo)
        self.assertIn("`progressione` aumenta con la rotazione degli IP", testo)
        self.assertIn("`01_base` resta stabile in tutti gli scenari", testo)
        self.assertNotRegex(testo, r"\d+\.\d+")

    def test_formatta_delta(self) -> None:
        self.assertEqual(elusione._formatta_delta(0.126), "+0.13")
        self.assertEqual(elusione._formatta_delta(-0.124), "-0.12")
        self.assertEqual(elusione._formatta_delta(0.001), "0.00")
        self.assertEqual(elusione._formatta_delta(-0.004), "0.00")


if __name__ == "__main__":
    unittest.main()
