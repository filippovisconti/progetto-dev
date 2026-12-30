"""Test del grafico vettoriale delle prestazioni al punto operativo."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from src.esperimento.valutazione import grafici, tabelle_confronto


def _metriche_finite() -> dict[str, dict[str, object]]:
    return {
        "01_base": {
            "recall_tier": {"facile": 0.5, "media": 0.29, "difficile": 0.0},
            "recall_tier_ic": {
                "facile": {"inf": 0.38, "sup": 0.62},
                "media": {"inf": 0.18, "sup": 0.41},
            },
            "falsi_incidenti_ora": 123.22,
            "falsi_incidenti_ora_ic_inf": 100.0,
            "falsi_incidenti_ora_ic_sup": 150.0,
            "episodi_non_rilevati": 144,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 36, "media": 45, "difficile": 63},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
        "02_char_distribution": {
            "recall_tier": {"facile": 0.5, "media": 0.57, "difficile": 0.57},
            "recall_tier_ic": {
                "facile": {"inf": 0.38, "sup": 0.62},
                "media": {"inf": 0.44, "sup": 0.69},
                "difficile": {"inf": None, "sup": None},
            },
            "falsi_incidenti_ora": 0.0,
            "falsi_incidenti_ora_ic_inf": 0.0,
            "falsi_incidenti_ora_ic_sup": 0.0,
            "episodi_non_rilevati": 90,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 36, "media": 27, "difficile": 27},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
        "03_hybrid": {
            "recall_tier": {"facile": 0.78, "media": 1.0, "difficile": 1.0},
            "recall_tier_ic": {
                "facile": {"inf": 0.67, "sup": 0.87},
                "media": {"inf": 0.94, "sup": 1.0},
                "difficile": {"inf": 0.94, "sup": 1.0},
            },
            "falsi_incidenti_ora": 0.27,
            "falsi_incidenti_ora_ic_inf": 0.1,
            "falsi_incidenti_ora_ic_sup": 0.6,
            "episodi_non_rilevati": 16,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 16, "media": 0, "difficile": 0},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
        "04_isolation_forest": {
            "recall_tier": {"facile": 0.2, "media": 0.33, "difficile": 0.5},
            "recall_tier_ic": {
                "facile": {"inf": 0.11, "sup": 0.32},
                "media": {"inf": 0.22, "sup": 0.46},
                "difficile": {"inf": 0.37, "sup": 0.63},
            },
            "falsi_incidenti_ora": 2.5,
            "falsi_incidenti_ora_ic_inf": None,
            "falsi_incidenti_ora_ic_sup": None,
            "episodi_non_rilevati": 100,
            "episodi_totali": 198,
            "episodi_mancati_tier": {"facile": 58, "media": 42, "difficile": 32},
            "episodi_totali_tier": {"facile": 72, "media": 63, "difficile": 63},
        },
    }


class GraficiTest(unittest.TestCase):
    def test_serie_quattro_rilevatori_in_ordine(self) -> None:
        metriche, nomi = grafici._serie_metriche({"metriche_test": _metriche_finite()})
        self.assertEqual(
            nomi,
            [
                "01_base",
                "02_char_distribution",
                "03_hybrid",
                "04_isolation_forest",
            ],
        )
        self.assertIn(grafici.NOME_OPACO, metriche)

    def test_errori_asimmetrici_da_ic(self) -> None:
        self.assertEqual(
            grafici._errori_asimmetrici(0.5, 0.25, 0.75, 1.0), (0.25, 0.25)
        )
        self.assertEqual(
            grafici._errori_asimmetrici(0.5, -0.2, 1.4, 1.0), (0.5, 0.5)
        )
        self.assertEqual(grafici._errori_asimmetrici(2.0, 1.0, 3.0), (1.0, 1.0))
        self.assertIsNone(grafici._errori_asimmetrici(0.5, None, 0.75, 1.0))
        self.assertIsNone(grafici._errori_asimmetrici(0.5, 0.25, None, 1.0))

    def test_serie_richiede_tutti_i_rilevatori(self) -> None:
        metriche = _metriche_finite()
        del metriche["04_isolation_forest"]
        with self.assertRaises(KeyError):
            grafici._serie_metriche({"metriche_test": metriche})

    def test_didascalia_segue_i_rilevatori_disegnati(self) -> None:
        testo = tabelle_confronto._didascalia_figura({"metriche_test": _metriche_finite()})
        self.assertIn(
            "rilevatori 01_base, 02_char_distribution, 03_hybrid e "
            "04_isolation_forest;",
            testo,
        )
        self.assertIn("intervalli di confidenza al 95%", testo)
        self.assertNotIn("budget", testo.lower())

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


if __name__ == "__main__":
    unittest.main()
