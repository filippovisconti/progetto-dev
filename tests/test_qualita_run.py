"""Controlli sul report di qualità della run di test (`qualita_run.md`)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.esperimento.attacchi.challenges_lib.gruppi import GROUPS as CHALLENGE_GROUPS
from src.esperimento.attacchi.varianti_lib.dati import DIFFICOLTA, FAMIGLIE
from src.esperimento.valutazione.dati import ContestoRun
from src.esperimento.valutazione.qualita_run import (
    genera_testo_qualita_run,
    scrivi_qualita_run,
)
from src.esperimento.valutazione.tabelle_valutazione import _cella_ritardi

CONFIG = {
    "RESULTS_DIR": "results",
    "EPISODI_PER_CELLA": "2",
    "GENERALIZZAZIONE_EPISODI": "5",
    "WARMUP_DURATION_DEV": "10s",
}


def _contesto(episodi: list[dict[str, str]], eventi: list[dict]) -> ContestoRun:
    return ContestoRun(
        run="test",
        eventi=eventi,
        manifest={
            "run": "test",
            "profile": "dev",
            "start_run_utc": "2026-01-01T00:00:00Z",
            "end_run_utc": "2026-01-01T01:00:00Z",
        },
        ore=1.0,
        episodi=episodi,
        richieste=[],
    )


class TestQualitaRun(unittest.TestCase):
    def test_conteggi_config_driven_e_5xx_timeout(self) -> None:
        episodi = [
            {"id_episodio": "test-injection-facile-01", "strumento": "requests"},
            {"id_episodio": "test-injection-facile-01-c2", "strumento": "requests"},
            {"id_episodio": "challenge-access-x", "strumento": "challenges"},
            {"id_episodio": "test-gobuster-01", "strumento": "gobuster"},
        ]
        eventi = [{"status": status} for status in (200, 500, 504, 408)]
        testo = genera_testo_qualita_run([_contesto(episodi, eventi)], CONFIG)
        attesi_matrice = (
            len(FAMIGLIE) * len(DIFFICOLTA) * int(CONFIG["EPISODI_PER_CELLA"]) * 2
        )
        attesi_challenge = sum(len(gruppo) for gruppo in CHALLENGE_GROUPS.values())
        attesi_gobuster = int(CONFIG["GENERALIZZAZIONE_EPISODI"])
        self.assertIn(
            f"| matrice | {attesi_matrice} | 2 | {attesi_matrice - 2} |", testo
        )
        self.assertIn(
            f"| challenge | {attesi_challenge} | 1 | {attesi_challenge - 1} |", testo
        )
        self.assertIn(
            f"| gobuster | {attesi_gobuster} | 1 | {attesi_gobuster - 1} |", testo
        )
        totale = attesi_matrice + attesi_challenge + attesi_gobuster
        self.assertIn(f"| **totale** | **{totale}** | **4** | **{totale - 4}** |", testo)
        # 200, 500, 504, 408: 3 errori = 1 risposta 5xx (500) + 2 timeout
        # (504 e 408), cioè categorie disgiunte senza doppio conteggio del 504.
        self.assertIn(
            "Richieste della run dopo il warmup: 4; risposte 5xx o timeout "
            "(status >= 500 o 408): 3 (75.0%), di cui 5xx 1 e timeout 408/504 2.",
            testo,
        )
        self.assertIn("Durata run: 3600.0 s.", testo)
        self.assertIn("Finestra warmup: dev (10.0 s)", testo)
        self.assertIn("Table: Controllo qualità della run di test", testo)
        self.assertIn("`CHALLENGE_GROUPS` in `challenges_lib/gruppi.py`", testo)
        self.assertNotIn("`challenges.py`", testo)
        for proibita in (
            "budget",
            "macro",
            "baseline",
            "opaco",
            "armonizzato",
            "fuori confronto",
        ):
            self.assertNotIn(proibita, testo.lower())

    def test_manifest_senza_date_non_crasha(self) -> None:
        contesto = ContestoRun(
            run="test",
            eventi=[],
            manifest={},
            ore=0.0,
            episodi=[],
            richieste=[],
        )
        testo = genera_testo_qualita_run([contesto], CONFIG)
        self.assertIn("Durata run: non disponibile.", testo)
        self.assertIn("Finestra warmup: non disponibile.", testo)
        self.assertIn("Richieste della run: non disponibili.", testo)

    def test_planned_end_non_spacciato_per_durata(self) -> None:
        contesto = ContestoRun(
            run="test",
            eventi=[],
            manifest={
                "run": "test",
                "profile": "dev",
                "start_run_utc": "2026-01-01T00:00:00Z",
                "planned_end_utc": "2026-01-01T01:00:00Z",
            },
            ore=0.0,
            episodi=[],
            richieste=[],
        )
        testo = genera_testo_qualita_run([contesto], CONFIG)
        self.assertIn("Durata run: non disponibile.", testo)
        self.assertNotIn("Durata run: 3600.0 s.", testo)
        self.assertIn("Finestra warmup: dev (10.0 s)", testo)

    def test_scrittura_in_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "results").mkdir()
            percorso = scrivi_qualita_run([_contesto([], [])], CONFIG, root)
            self.assertEqual(percorso, root / "results" / "qualita_run.md")
            self.assertTrue(percorso.is_file())
            self.assertFalse((root / "data").exists())

    def test_ritardo_non_applicabile_senza_rilevamenti(self) -> None:
        self.assertEqual(
            _cella_ritardi(
                {
                    "episodi_rilevati": 0,
                    "ritardo_medio": 0.0,
                    "ritardo_mediano": 0.0,
                    "ritardo_p95": 0.0,
                }
            ),
            "n.d.",
        )
        self.assertEqual(
            _cella_ritardi(
                {
                    "episodi_rilevati": 1,
                    "ritardo_medio": 1.0,
                    "ritardo_mediano": 1.0,
                    "ritardo_p95": 1.0,
                }
            ),
            "1.00 / 1.00 / 1.00",
        )


if __name__ == "__main__":
    unittest.main()
