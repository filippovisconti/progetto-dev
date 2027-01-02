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

from src.esperimento.formattazione import _escape_latex
from src.esperimento.rilevatori import spiegazione
from src.esperimento.rilevatori.comuni import Allarme
from src.esperimento.valutazione import esempi as esempi_mod
from src.esperimento.valutazione.dati import ContestoRun
from src.esperimento.valutazione.esempi import (
    genera_esempi_allarmi,
    scrivi_esempi_allarmi,
)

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
            "01_base",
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
            "02_char_distribution",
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
                "n_parametri_sconosciuti": 0,
                "parametri_sconosciuti": [],
                "contributo": 2.5,
            },
            {
                "alfa_smoothing": 0.001,
                "percentile_val": 99.5,
                "n_parametri_train": 2,
                "nomi_parametro_train": 2,
                "n_parametri_sconosciuti_max": 0.0,
                "soglia": 4.0,
            },
        ),
        allarme(
            "03_hybrid",
            "richiesta",
            130,
            "2.2.2.2",
            "rI",
            7.25,
            {
                "componente": "payload",
                "score_payload": 3.0,
                "secondi_in_ingresso": 2.0,
                "tasso_deviante": 0.0,
                "score_rate": 0.0,
                "p_rate_grezzo": 1.0,
                "rate_persistente": False,
                "parametri": ["q"],
            },
            {
                "metodo": "soglie per componente su val",
                "n_val": 1000,
                "soglia": 0.5,
                "soglia_payload": 0.5,
                "soglia_progressione": 10.0,
                "soglia_rate": 2.0,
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
                campi = spiegazione.spiega_allarme(allarme_caso, "GET /login?id=1")
                self.assertEqual(
                    campi["timestamp_utc"], allarme_caso.timestamp_utc.isoformat()
                )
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
                # La richiesta completa resta nel suo campo, non si ripete nella frase.
                self.assertNotIn("GET /login?id=1", campi["frase"])

    def test_frase_contiene_feature_e_riferimenti(self) -> None:
        casi = {a.tentativo: a for a in esempi_per_rilevatore()}
        campi_0 = spiegazione.spiega_allarme(casi["01_base"], "GET /" + "a" * 79)
        self.assertIn("lunghezza_uri=80", campi_0["feature"])
        self.assertIn("scarto_dalla_mediana=68", campi_0["feature"])
        self.assertIn("mediana normale della lunghezza URI", campi_0["frase"])
        self.assertIn("5.00", campi_0["frase"])

        campi_c = spiegazione.spiega_allarme(casi["03_hybrid"], "POST /search")
        self.assertIn("score_payload=3.00", campi_c["feature"])
        self.assertIn("soglia_payload=0.50", campi_c["riferimento_normale"])
        self.assertNotIn("score_rate", campi_c["feature"])
        self.assertIn("soglia payload", campi_c["frase"])
        self.assertNotIn("POST /search", campi_c["frase"])

    def test_hybrid_finestra_spiegato_come_finestra(self) -> None:
        fine = BASE + timedelta(seconds=60)
        allarme_caso = allarme(
            "03_hybrid",
            "finestra",
            60,
            "2.2.2.2",
            "",
            0.8,
            {
                "componente": "progressione",
                "secondi_in_ingresso": 12.0,
                "tasso_deviante": 0.0,
                "score_rate": 0.0,
                "p_rate_grezzo": 1.0,
                "rate_persistente": False,
            },
            {
                "metodo": "soglie per componente su val",
                "n_val": 1000,
                "soglia": 5.0,
                "soglia_payload": 0.5,
                "soglia_progressione": 5.0,
                "soglia_rate": 2.0,
            },
            inizio=fine - timedelta(seconds=60),
            fine=fine,
        )
        campi = spiegazione.spiega_allarme(allarme_caso)
        self.assertIn("finestra", campi["richiesta"])
        self.assertIn("finestra", campi["frase"])
        self.assertIn("secondi_in_ingresso=12.00", campi["feature"])
        self.assertIn("soglia_progressione=5.00", campi["riferimento_normale"])

    def test_char_distribution_cita_carattere_e_parametro_piu_raro(self) -> None:
        casi = {a.tentativo: a for a in esempi_per_rilevatore()}
        campi_a = spiegazione.spiega_allarme(casi["02_char_distribution"], "GET /x")
        self.assertIn("carattere «%»", campi_a["frase"])
        self.assertIn("parametro q", campi_a["frase"])
        self.assertIn("è il più raro", campi_a["frase"])
        # Con n_parametri anomalo il campo feature elenca solo le anomalie.
        self.assertNotIn("carattere_piu_raro", campi_a["feature"])

        # Senza riferimenti normali, il campo feature elenca anche il raro.
        non_anomalo = replace(casi["02_char_distribution"], valori_normali={})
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
        campi_a = spiegazione.spiega_allarme(casi["02_char_distribution"], "GET /x")
        self.assertIn("n_parametri_train=2", campi_a["riferimento_normale"])
        self.assertIn("supera", campi_a["frase"])
        self.assertNotIn("non supera", campi_a["frase"])

        # Nessuna feature anomala: _contributi ricade sui confronti non superati.
        c_fallback = replace(casi["02_char_distribution"], features={"n_parametri": 1})
        contributi_c = spiegazione._contributi(c_fallback)
        self.assertEqual(
            [chiave for chiave, _, _ in contributi_c],
            ["n_parametri"],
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

    def test_esempi_attacchi_e_falsi_deterministici(self) -> None:
        attacchi = esempi_per_rilevatore()
        esempi = [
            {
                "allarme": attacchi[0],
                "richiesta": "GET /?id=1' OR 1=1",
                "attacco": True,
                "tipo": "sqli",
                "run": "test1",
                "rilevatore": "01_base",
            },
            {
                "allarme": attacchi[1],
                "richiesta": "GET /?q=1' OR 1=1",
                "attacco": True,
                "tipo": "sqli",
                "run": "test1",
                "rilevatore": "02_char_distribution",
            },
            {
                "allarme": attacchi[2],
                "richiesta": "POST /search",
                "attacco": False,
                "tipo": "",
                "run": "test1",
                "rilevatore": "03_hybrid",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            percorso = scrivi_esempi_allarmi(
                Path(tmp) / "allarmi_esempi.md", esempi
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertEqual(testo.count("### Tipo `sqli`"), 1)
        self.assertNotIn("### Tipo `xss`", testo)
        self.assertEqual(testo.count("### Falso allarme"), 1)
        self.assertNotIn("Tipi di attacco senza allarmi", testo)
        self.assertNotIn("Allarmi con punteggio più alto", testo)
        sezione_attacchi = testo.split("**Allarmi per tipo di attacco**", 1)[1].split(
            "\n## ", 1
        )[0]
        self.assertIn("```{=latex}", sezione_attacchi)
        self.assertIn(r"\begin{tabular}", sezione_attacchi)
        self.assertNotIn("- **Rilevatore:**", sezione_attacchi)
        sezione_falsi = testo.split("**Falsi allarmi**", 1)[1]
        self.assertIn("```{=latex}", sezione_falsi)
        self.assertIn(r"\needspace{0.47\textheight}", sezione_falsi)
        self.assertIn(r"\begin{tabular}", sezione_falsi)
        self.assertIn(r"\multirow{2}{*}{\textbf{Identità}}", sezione_falsi)
        self.assertIn(r"\multirow{3}{*}{\textbf{Segnalazione}}", sezione_falsi)
        self.assertIn(r"\multirow{3}{*}{\textbf{Motivazione}}", sezione_falsi)
        self.assertIn(r"\multicolumn{3}", sezione_falsi)
        self.assertIn(r"\renewcommand{\arraystretch}{1.2}", sezione_falsi)
        self.assertIn(r"\allowbreak{}", sezione_falsi)
        self.assertNotIn("- **Rilevatore:**", sezione_falsi)
        for etichetta in (
            "Rilevatore",
            "Run",
            "Timestamp UTC",
            "IP",
            "Richiesta",
            "Componente dominante",
            "Punteggio",
            "Feature che hanno contribuito",
            "Valori di riferimento",
            "Spiegazione",
        ):
            self.assertIn(rf"\textbf{{{etichetta}}}", sezione_falsi)

    def test_capitolo_esempi_in_corpo_piu_piccolo_e_ripristino(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            percorso = scrivi_esempi_allarmi(
                Path(tmp) / "allarmi_esempi.md", []
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertTrue(
            testo.startswith("```{=latex}\n\\begingroup\\small\n```\n\n## ")
        )
        self.assertTrue(testo.rstrip().endswith("\\endgroup\n```"))

    def test_escape_latex_tabella_falsi_allarmi(self) -> None:
        self.assertEqual(
            _escape_latex("GET /a_b?q=100%&x={1}|~^#"),
            r"GET /a\_b?q=100\%\&x=\{1\}\textbar{}\textasciitilde{}"
            r"\textasciicircum{}\#",
        )

    def test_tronca_richiesta_a_150_caratteri_solo_get(self) -> None:
        corta = "GET /breve"
        self.assertEqual(esempi_mod._tronca_richiesta(corta), corta)
        lunga_get = "GET /" + "a" * 200 + "FINE5"
        troncata = esempi_mod._tronca_richiesta(lunga_get)
        self.assertEqual(len(troncata), 150)
        self.assertEqual(troncata[:140], lunga_get[:140])
        self.assertEqual(troncata[140:145], "[...]")
        self.assertEqual(troncata[-5:], "FINE5")
        self.assertEqual(esempi_mod._tronca_richiesta("x" * 150), "x" * 150)
        for metodo in ("POST", "PUT", "DELETE", "PATCH"):
            lunga = f"{metodo} /" + "a" * 200 + "FINE5"
            self.assertEqual(esempi_mod._tronca_richiesta(lunga), lunga)
        self.assertEqual(esempi_mod._tronca_richiesta("GET /" + "a" * 144), "GET /" + "a" * 144)

    def test_monospace_percorsi_e_coppie_chiave_valore(self) -> None:
        formattato = esempi_mod._evidenzia_percorsi("GET /a_b?x=1&y=2 e «/c/d»")
        self.assertEqual(formattato.count(r"\texttt{"), 2)
        self.assertIn(
            r"\texttt{/\allowbreak{}a\_\allowbreak{}b?\allowbreak{}x="
            r"\allowbreak{}1\&\allowbreak{}y=\allowbreak{}2}",
            formattato,
        )
        self.assertIn(r"\texttt{/\allowbreak{}c/\allowbreak{}d}", formattato)
        self.assertIn("GET ", formattato)
        self.assertIn(" e «", formattato)
        self.assertEqual(
            esempi_mod._formatta_coppie_latex("alfa_smoothing=0.0010; metodo=val ore"),
            r"\texttt{alfa\_smoothing=0.0010}; \texttt{metodo=val ore}",
        )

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
            primo = scrivi_esempi_allarmi(Path(tmp) / "a.md", esempi)
            secondo = scrivi_esempi_allarmi(
                Path(tmp) / "b.md", list(reversed(esempi))
            )
            self.assertEqual(
                primo.read_text(encoding="utf-8"), secondo.read_text(encoding="utf-8")
            )

    def test_nessuna_lettura_registro(self) -> None:
        sorgente = Path(spiegazione.__file__).read_text(encoding="utf-8")
        self.assertNotIn("registro_attacchi", sorgente)
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("builtins.open", vieta_registro(builtins.open)),
            patch.object(Path, "read_text", vieta_registro(Path.read_text)),
        ):
            for allarme_caso in esempi_per_rilevatore():
                spiegazione.spiega_allarme(allarme_caso, "GET /x")
            scrivi_esempi_allarmi(
                Path(tmp) / "esempi.md",
                [
                    {
                        "allarme": esempi_per_rilevatore()[0],
                        "richiesta": "GET /x",
                        "attacco": False,
                        "tipo": "",
                        "run": "test1",
                        "rilevatore": "01_base",
                    }
                ],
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
            "01_base",
            "richiesta",
            5,
            "2.2.2.2",
            "att-1",
            8.0,
            {"lunghezza_uri": 12, "scarto_dalla_mediana": 8},
            {"mediana_lunghezza_uri": 4, "mad_effettiva": 1, "soglia": 5.0},
        )
        falso = allarme(
            "02_char_distribution",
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
                "01_base": {"allarmi_test": [[attacco, falso]]},
                "02_char_distribution": {"allarmi_test": [[falso]]},
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            percorso = genera_esempi_allarmi(risultati, [contesto], CONFIG, Path(tmp))
            self.assertEqual(
                percorso,
                Path(tmp) / "results" / "allarmi_esempi.md",
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertIn(
            r"GET \texttt{/\allowbreak{}login?\allowbreak{}id=\allowbreak{}1}",
            testo,
        )
        self.assertIn(r"GET \texttt{/\allowbreak{}home}", testo)
        self.assertIn("### Tipo `sqli`", testo)
        self.assertIn("### Falso allarme", testo)
        self.assertNotIn(r"login?\allowbreak{}id=", testo.split("**Falsi allarmi**")[1])


class SpiegazioneNuoveFeatureTest(unittest.TestCase):
    def _allarme_base(
        self, sec: int, score: float, request_id: str | None = None
    ) -> Allarme:
        return allarme(
            "01_base",
            "richiesta",
            sec,
            "10.0.0.1",
            request_id or f"r-{sec}",
            score,
            {"lunghezza_uri": 80, "scarto_dalla_mediana": 68},
            {"mediana_lunghezza_uri": 12, "mad_effettiva": 1, "soglia": 4.0},
        )

    def test_progressione_usa_secondi_ingresso_e_interni_distinti(self) -> None:
        allarme_prog = allarme(
            "progressione",
            "finestra",
            120,
            "10.0.0.3",
            "",
            3.0,
            {"secondi_in_ingresso": 12.0, "interni_distinti": 1},
            {"percentile_val": 99.5, "soglia": 5.0, "min_interni": 2},
            inizio=BASE + timedelta(seconds=60),
            fine=BASE + timedelta(seconds=120),
        )
        campi = spiegazione.spiega_allarme(allarme_prog)
        frase = campi["frase"]
        self.assertIn("secondi in ingresso", frase)
        self.assertIn("soglia normale", frase)
        self.assertIn("supera", frase)
        self.assertIn("interni distinti", frase)
        self.assertIn("minimo interni richiesto", frase)
        self.assertIn("è inferiore a", frase)
        self.assertEqual(
            spiegazione._RIFERIMENTI["progressione"],
            {
                "secondi_in_ingresso": ("soglia", ">"),
                "interni_distinti": ("min_interni", "<"),
            },
        )
        for vecchia in (
            "interni_senza_ingresso",
            "path_mai_visti",
            "percentile_interni_senza_ingresso",
            "percentile_path_mai_visti",
        ):
            self.assertNotIn(vecchia, spiegazione._ETICHETTE)

    def test_hybrid_mostra_componente_dominante_anche_con_altre_anomalie(self) -> None:
        allarme_hybrid = allarme(
            "03_hybrid",
            "finestra",
            360,
            "10.0.0.7",
            "",
            5.5,
            {
                "componente": "payload",
                "score_payload": 5.5,
                "secondi_in_ingresso": 0.0,
                "tasso_deviante": 3.0,
                "score_rate": 3.0,
                "p_rate_grezzo": 0.001,
                "rate_persistente": True,
            },
            {
                "metodo": "soglie per componente su val",
                "n_val": 1000,
                "soglia": 1.0,
                "soglia_payload": 1.0,
                "soglia_progressione": 2.0,
                "soglia_rate": 2.0,
            },
            inizio=BASE + timedelta(seconds=300),
            fine=BASE + timedelta(seconds=360),
        )
        campi = spiegazione.spiega_allarme(allarme_hybrid)
        self.assertIn("componente dominante", campi["frase"])
        self.assertIn("payload", campi["frase"])
        self.assertIn("componente=payload", campi["feature"])
        self.assertIn("score_rate=3.00", campi["feature"])
        self.assertIn("p_rate_grezzo", spiegazione._PROBABILITA)
        self.assertIn("p_rate_grezzo", spiegazione._ETICHETTE)
        self.assertIn("rate_persistente", spiegazione._ETICHETTE)

    def test_hybrid_enumerazione_spiega_template_e_valori(self) -> None:
        allarme_enum = allarme(
            "03_hybrid",
            "finestra",
            420,
            "10.0.0.9",
            "",
            54.0,
            {
                "componente": "enumerazione",
                "score_enumerazione": 54.0,
                "template_piu_enumerato": "/api/BasketItems/{n}",
                "valori_distinti_template": 54,
                "id_numerici_distinti": 54,
                "contributo_id": 54.0,
                "template_sconosciuti": 0,
                "contributo_metodo": 1.0,
                "metodo_piu_anomalo": "DELETE /api/BasketItems/{n}",
                "esiti_sospetti": 7,
                "template_esiti": "/api/BasketItems/{n}",
                "contributo_esiti": 7.0,
                "path_esempio": "/api/BasketItems/1",
            },
            {
                "metodo": "soglie per componente su val",
                "n_val": 5380,
                "soglia": 13.0,
                "soglia_enumerazione": 13.0,
                "soglia_payload": 142.76,
                "soglia_progressione": 0.0,
                "soglia_rate": 3.17,
            },
            inizio=BASE + timedelta(seconds=360),
            fine=BASE + timedelta(seconds=420),
        )
        campi = spiegazione.spiega_allarme(allarme_enum)
        self.assertIn("score_enumerazione=54.00", campi["feature"])
        self.assertIn("template_piu_enumerato=/api/BasketItems/{n}", campi["feature"])
        self.assertIn("valori_distinti_template=54", campi["feature"])
        self.assertIn("id_numerici_distinti=54", campi["feature"])
        self.assertIn("metodo_piu_anomalo=DELETE /api/BasketItems/{n}", campi["feature"])
        self.assertIn("contributo_esiti=7.00", campi["feature"])
        self.assertIn("componente=enumerazione", campi["feature"])
        self.assertIn("/api/BasketItems/{n}", campi["frase"])

    def test_char_distribution_spiega_parametro_sconosciuto(self) -> None:
        allarme_a = allarme(
            "02_char_distribution",
            "richiesta",
            10,
            "10.0.0.1",
            "r-probe",
            20.0,
            {
                "n_parametri": 2,
                "n_caratteri": 20,
                "parametri": ["q", "probe"],
                "carattere_piu_raro": "0",
                "parametro_piu_raro": "probe",
                "contributo": 2.0,
                "n_parametri_sconosciuti": 1,
                "parametri_sconosciuti": ["probe"],
            },
            {
                "alfa_smoothing": 0.001,
                "percentile_val": 99.5,
                "n_parametri_train": 2,
                "nomi_parametro_train": 2,
                "n_parametri_sconosciuti_max": 0.0,
                "soglia": 4.0,
            },
        )
        campi = spiegazione.spiega_allarme(allarme_a)
        self.assertIn("n_parametri_sconosciuti=1", campi["feature"])
        self.assertIn("probe", campi["frase"])

    def test_seleziona_esempi_limite_e_determinismo(self) -> None:
        esempi = [
            {
                "allarme": self._allarme_base(sec, 1.0),
                "richiesta": f"GET /{sec}",
                "rilevatore": "01_base",
                "run": "test1",
                "tipo": f"t{i:02d}",
                "attacco": True,
            }
            for i, sec in enumerate(range(1, 13))
        ] + [
            {
                "allarme": self._allarme_base(sec, 1.0),
                "richiesta": f"GET /{sec}",
                "rilevatore": "01_base",
                "run": "test1",
                "tipo": "",
                "attacco": False,
            }
            for sec in range(50, 56)
        ]
        attacchi, falsi = esempi_mod.seleziona_esempi(esempi)
        self.assertEqual(len(attacchi), esempi_mod.N_ESEMPI_ATTACCO)
        self.assertEqual(len(falsi), esempi_mod.N_FALSI_ESEMPI)
        self.assertEqual(
            [esempio["tipo"] for esempio in attacchi],
            [f"t{i:02d}" for i in range(esempi_mod.N_ESEMPI_ATTACCO)],
        )
        self.assertEqual(
            (attacchi, falsi),
            esempi_mod.seleziona_esempi(list(reversed(esempi))),
        )

    def test_file_esempi_contiene_componente_e_criteri(self) -> None:
        attacchi = esempi_per_rilevatore()
        esempi = [
            {
                "allarme": allarme_caso,
                "richiesta": f"richiesta {i}",
                "rilevatore": allarme_caso.tentativo,
                "run": "test1",
                "tipo": f"tipo{i}",
                "attacco": True,
            }
            for i, allarme_caso in enumerate(attacchi)
        ]
        hybrid_top = allarme(
            "03_hybrid",
            "finestra",
            420,
            "10.0.0.8",
            "",
            99.0,
            {
                "componente": "rate",
                "score_payload": 0.0,
                "secondi_in_ingresso": 0.0,
                "tasso_deviante": 99.0,
                "score_rate": 99.0,
                "p_rate_grezzo": 0.001,
                "rate_persistente": True,
            },
            {
                "metodo": "soglie per componente su val",
                "n_val": 1000,
                "soglia": 0.5,
                "soglia_payload": 0.5,
                "soglia_progressione": 0.5,
                "soglia_rate": 0.5,
            },
            inizio=BASE + timedelta(seconds=360),
            fine=BASE + timedelta(seconds=420),
        )
        esempi.append(
            {
                "allarme": hybrid_top,
                "richiesta": "POST /search",
                "rilevatore": "03_hybrid",
                "run": "test1",
                "tipo": "rate",
                "attacco": True,
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            percorso = Path(tmp) / "allarmi_esempi.md"
            scrivi_esempi_allarmi(percorso, esempi)
            testo = percorso.read_text(encoding="utf-8")
        self.assertIn("Gli esempi sono scelti in modo deterministico", testo)
        self.assertIn("il primo allarme di ogni tipo di attacco", testo)
        self.assertIn(f"al massimo {esempi_mod.N_ESEMPI_ATTACCO} tipi", testo)
        self.assertIn("verità di riferimento", testo)
        self.assertIn("rilevatori e spiegatori non leggono", testo)
        self.assertNotIn("Allarmi con punteggio più alto", testo)
        self.assertNotIn("Tipi di attacco senza allarmi", testo)
        sezione = testo.split("**Allarmi per tipo di attacco**", 1)[1].split(
            "\n## ", 1
        )[0]
        self.assertIn("99.00", sezione)
        self.assertIn(r"\texttt{03\_hybrid}", sezione)
        self.assertIn(r"\textbf{Componente dominante}", sezione)
        self.assertIn(r"\textbf{Rilevatore}", sezione)
        self.assertIn(r"\textbf{Punteggio}", sezione)
        self.assertIn("rate", sezione)
        self.assertIn("non applicabile (rilevatore non composito)", sezione)
        self.assertNotIn("- **Rilevatore:**", sezione)


if __name__ == "__main__":
    unittest.main()
