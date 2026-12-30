"""Test del grafico vettoriale delle prestazioni al punto operativo."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib") is not None,
        "matplotlib non installato in locale",
    )
    def test_etichette_senza_sovrapposizioni(self) -> None:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.text import Text

        config = {"RESULTS_DIR": "results", "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0"}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(plt, "close"):
            grafici.disegna_confronto_punti_operativi(
                {"metriche_test": _metriche_finite()}, config, Path(tmp)
            )
            figura = plt.gcf()
            figura.canvas.draw()
            renderer = figura.canvas.get_renderer()
        try:
            testi = [
                (testo.get_text(), testo.get_window_extent(renderer))
                for testo in figura.findobj(Text)
                if testo.get_visible() and testo.get_text().strip()
            ]
            bordo = figura.bbox
            for valore, riquadro in testi:
                self.assertGreaterEqual(riquadro.x0, bordo.x0 - 0.5, valore)
                self.assertGreaterEqual(riquadro.y0, bordo.y0 - 0.5, valore)
                self.assertLessEqual(riquadro.x1, bordo.x1 + 0.5, valore)
                self.assertLessEqual(riquadro.y1, bordo.y1 + 0.5, valore)
            for indice, (primo, a) in enumerate(testi):
                for secondo, b in testi[indice + 1 :]:
                    sovrapposizione_x = min(a.x1, b.x1) - max(a.x0, b.x0)
                    sovrapposizione_y = min(a.y1, b.y1) - max(a.y0, b.y0)
                    self.assertFalse(
                        sovrapposizione_x > 0.5 and sovrapposizione_y > 0.5,
                        f"etichette sovrapposte: {primo!r} e {secondo!r}",
                    )
        finally:
            plt.close(figura)


if __name__ == "__main__":
    unittest.main()
