#!/usr/bin/env python3
"""Controlli sul report separato del riferimento 04_isolation_forest."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from src.esperimento.valutazione import baseline
from src.esperimento.valutazione.dati import RILEVATORI_MATRICE


def _metriche_test(falsi_incidenti_ora: float) -> dict[str, Any]:
    return {
        "ore": 3.7,
        "incidenti": 76,
        "incidenti_falsi": 1,
        "incidenti_veri": 75,
        "falsi_incidenti_ora": falsi_incidenti_ora,
        "falsi_incidenti_ora_ic_inf": 0.01,
        "falsi_incidenti_ora_ic_sup": 1.51,
        "minuti_per_falso_incidente": 222.0,
        "recall_episodio": 0.39,
        "recall_episodio_ic_inf": 0.32,
        "recall_episodio_ic_sup": 0.46,
        "episodi_non_rilevati": 118,
        "episodi_totali": 193,
        "ritardo_medio": 47.67,
        "ritardo_mediano": 49.0,
        "ritardo_p95": 83.4,
        "precision_incidenti": 0.99,
        "precision_incidenti_ic_inf": 0.93,
        "precision_incidenti_ic_sup": 1.0,
        "precision_allarmi": 0.99,
        "allarmi": 81,
        "allarmi_falsi": 1,
        "richieste_normali": 146164,
        "falsi_allarmi_per_1000_richieste_normali": 0.01,
        "falsi_allarmi_ora": 0.27,
        "falsi_allarmi_ora_ic_inf": 0.01,
        "falsi_allarmi_ora_ic_sup": 1.51,
        "recall_tier": {"facile": 0.5, "media": 0.4, "difficile": 0.33},
        "recall_tier_ic": {
            nome: {"inf": 0.2, "sup": 0.8} for nome in ("facile", "media", "difficile")
        },
        "episodi_totali_tier": {"facile": 60, "media": 66, "difficile": 67},
        "episodi_mancati_tier": {"facile": 30, "media": 40, "difficile": 45},
    }


def _metriche_challenge() -> dict[str, Any]:
    return {
        "recall_episodio": 0.5,
        "recall_episodio_ic_inf": 0.07,
        "recall_episodio_ic_sup": 0.93,
        "episodi_non_rilevati": 1,
        "episodi_totali": 2,
        "recall_categoria": {"A05:2025 Injection": 0.5},
        "recall_categoria_ic": {"A05:2025 Injection": {"inf": 0.07, "sup": 0.93}},
        "episodi_valutati": [
            {"categoria_owasp": "A05:2025 Injection", "rilevato": True},
            {"categoria_owasp": "A05:2025 Injection", "rilevato": False},
        ],
    }


class BaselineReportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = {
            "RESULTS_DIR": "results",
            "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
            "BOOTSTRAP_ALPHA": "0.05",
        }
        self.punto = {"soglia": 0.72, "falsi_incidenti_ora_val": 0.67}

    def test_fuori_matricola_e_nome_coerente(self) -> None:
        nomi = [nome for nome, _modulo, _ in RILEVATORI_MATRICE]
        self.assertNotIn(baseline.NOME_RILEVATORE, nomi)
        self.assertEqual(baseline.NOME_FILE, "baseline_04.md")

    def test_report_rispetta_budget_e_contiene_tabelle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            percorso = baseline.scrivi_report_baseline(
                {
                    "punto": self.punto,
                    "metriche_test": _metriche_test(0.27),
                    "metriche_challenge": _metriche_challenge(),
                },
                self.config,
                base,
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertEqual(percorso.name, "baseline_04.md")
        self.assertIn("rispetta il budget", testo)
        self.assertIn("A05:2025 Injection", testo)
        self.assertIn(r"IC 95\%", testo)
        self.assertIn("Recall del riferimento 04_isolation_forest per difficoltà", testo)
        self.assertNotIn("D28", testo)
        self.assertNotIn("opaco", testo)

    def test_report_senza_challenge_omette_sezione(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            percorso = baseline.scrivi_report_baseline(
                {
                    "punto": self.punto,
                    "metriche_test": _metriche_test(0.27),
                    "metriche_challenge": None,
                },
                self.config,
                Path(tmp),
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertIn(r"Riferimento 04\_isolation\_forest sul test.", testo)
        self.assertNotIn("categoria OWASP", testo)
        self.assertNotIn("Sulle challenge", testo)

    def test_valuta_baseline_senza_challenge(self) -> None:
        metriche_test = _metriche_test(0.27)
        cfg = {"RESULTS_DIR": "results"}
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(baseline, "prepara_train_val", return_value=([], [], None)),
            mock.patch.object(
                baseline, "prepara_rilevatore", return_value=(None, self.punto)
            ),
            mock.patch.object(baseline, "lista_run", return_value=["test1"]) as lista,
            mock.patch.object(baseline, "carica_contesto", return_value=mock.Mock()),
            mock.patch.object(baseline, "punteggi_test", return_value=[]),
            mock.patch.object(baseline, "filtra_candidati", return_value=[]),
            mock.patch.object(baseline, "valuta_run", return_value={"run": "test1"}),
            mock.patch.object(
                baseline, "aggrega_run", return_value=metriche_test
            ) as aggrega,
        ):
            risultati = baseline.valuta_baseline(cfg, Path(tmp))
        self.assertEqual(risultati["metriche_test"], metriche_test)
        self.assertIsNone(risultati["metriche_challenge"])
        lista.assert_called_once_with(cfg, "RUNS_TEST")
        aggrega.assert_called_once()

    def test_report_supera_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            percorso = baseline.scrivi_report_baseline(
                {
                    "punto": {"soglia": 0.72, "falsi_incidenti_ora_val": 1.5},
                    "metriche_test": _metriche_test(1.5),
                    "metriche_challenge": _metriche_challenge(),
                },
                self.config,
                Path(tmp),
            )
            testo = percorso.read_text(encoding="utf-8")
        self.assertIn("supera il budget", testo)


if __name__ == "__main__":
    unittest.main()
