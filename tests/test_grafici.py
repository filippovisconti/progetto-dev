"""Test del grafico vettoriale delle prestazioni al punto operativo."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from src.esperimento.valutazione import grafici, tabelle


def _metriche_finite() -> dict[str, dict[str, object]]:
    return {
        "01_base": {
            "recall_tier": {"facile": 0.5, "media": 0.29, "difficile": 0.0},
            "falsi_incidenti_ora": 123.22,
            "episodi_non_rilevati": 144,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 36, "media": 45, "difficile": 63},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
        "02_char_distribution": {
            "recall_tier": {"facile": 0.5, "media": 0.57, "difficile": 0.57},
            "falsi_incidenti_ora": 0.0,
            "episodi_non_rilevati": 90,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 36, "media": 27, "difficile": 27},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
        "03_hybrid": {
            "recall_tier": {"facile": 0.78, "media": 1.0, "difficile": 1.0},
            "falsi_incidenti_ora": 0.27,
            "episodi_non_rilevati": 16,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 16, "media": 0, "difficile": 0},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
    }


def _metriche_baseline() -> dict[str, object]:
    return {
        "recall_tier": {"facile": 0.2, "media": 0.33, "difficile": 0.5},
        "falsi_incidenti_ora": 2.5,
        "episodi_non_rilevati": 100,
        "episodi_totali": 198,
        "episodi_mancati_tier": {"facile": 58, "media": 42, "difficile": 32},
        "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
    }


class GraficiTest(unittest.TestCase):
    def test_serie_senza_baseline_resta_compatibile(self) -> None:
        metriche, nomi = grafici._serie_metriche(
            {"metriche_test": _metriche_finite()}, None
        )
        self.assertEqual(
            nomi, ["01_base", "02_char_distribution", "03_hybrid"]
        )
        self.assertNotIn(grafici.NOME_BASELINE, metriche)

    def test_serie_con_baseline_aggiunge_quarto_rilevatore(self) -> None:
        metriche, nomi = grafici._serie_metriche(
            {"metriche_test": _metriche_finite()}, _metriche_baseline()
        )
        self.assertEqual(nomi[-1], grafici.NOME_BASELINE)
        self.assertIn(grafici.NOME_BASELINE, metriche)
        self.assertEqual(len(nomi), 4)

    def test_didascalia_segue_i_rilevatori_disegnati(self) -> None:
        senza = tabelle._didascalia_figura({"metriche_test": _metriche_finite()})
        self.assertIn(
            "rilevatori 01_base, 02_char_distribution e 03_hybrid;", senza
        )
        self.assertNotIn("04_isolation_forest", senza)
        con = tabelle._didascalia_figura(
            {
                "metriche_test": _metriche_finite(),
                "baseline": {"metriche_test": _metriche_baseline()},
            }
        )
        self.assertIn(
            "rilevatori 01_base, 02_char_distribution, 03_hybrid e "
            "04_isolation_forest;",
            con,
        )

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib") is not None,
        "matplotlib non installato in locale",
    )
    def test_disegna_confronto_punti_operativi(self) -> None:
        config = {"RESULTS_DIR": "results", "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0"}
        with tempfile.TemporaryDirectory() as tmp:
            percorso = grafici.disegna_confronto_punti_operativi(
                {"metriche_test": _metriche_finite()}, config, Path(tmp)
            )
            self.assertEqual(
                percorso, Path(tmp) / "results" / grafici.NOME_FILE_CONFRONTO
            )
            self.assertTrue(percorso.is_file())
            self.assertTrue(percorso.read_bytes().startswith(b"%PDF-"))
            self.assertGreater(percorso.stat().st_size, 1000)

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib") is not None,
        "matplotlib non installato in locale",
    )
    def test_disegna_confronto_con_baseline(self) -> None:
        config = {"RESULTS_DIR": "results", "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0"}
        with tempfile.TemporaryDirectory() as tmp:
            percorso = grafici.disegna_confronto_punti_operativi(
                {"metriche_test": _metriche_finite()},
                config,
                Path(tmp),
                metriche_baseline=_metriche_baseline(),
            )
            self.assertTrue(percorso.is_file())
            self.assertTrue(percorso.read_bytes().startswith(b"%PDF-"))
            self.assertGreater(percorso.stat().st_size, 1000)


if __name__ == "__main__":
    unittest.main()
