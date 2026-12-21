#!/usr/bin/env python3
"""Test mirati alla fusione B+C: chiavi, politiche, determinismo e harness.

Usa solo allarmi sintetici: nessun dataset reale né modello addestrato.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from esperimenti import fusione, valuta_strategie
from src import tentativo_b_iforest, tentativo_c_sequenze
from src.rilevatori_comuni import Allarme, arrotonda_score

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
CONFIG: dict[str, str] = {"SCORE_DECIMAL_PLACES": "4"}


def finestra(
    ip: str,
    inizio_sec: int,
    score: float,
    features: dict | None = None,
    soglia: float = 0.5,
) -> Allarme:
    """Allarme a finestra sintetico con estremi di 60 secondi."""
    inizio = BASE + timedelta(seconds=inizio_sec)
    fine = inizio + timedelta(seconds=60)
    return Allarme(
        tentativo="orig",
        granularita="finestra",
        timestamp_utc=fine,
        ip=ip,
        request_id="",
        score=score,
        features=features or {},
        valori_normali={"soglia": soglia},
        finestra_start=inizio,
        finestra_end=fine,
    )


class TestCombina(unittest.TestCase):
    def test_and_tiene_solo_intersezione(self) -> None:
        b = [finestra("10.0.0.1", 0, 2.0), finestra("10.0.0.2", 0, 3.0)]
        c = [finestra("10.0.0.1", 0, 4.0), finestra("10.0.0.3", 0, 5.0)]
        fusi = fusione.combina(b, c, "and", "TEST-AND", CONFIG)
        self.assertEqual(len(fusi), 1)
        self.assertEqual(fusi[0].ip, "10.0.0.1")
        self.assertEqual(fusi[0].tentativo, "TEST-AND")

    def test_or_unione_senza_duplicati(self) -> None:
        b = [finestra("10.0.0.1", 0, 2.0), finestra("10.0.0.2", 0, 3.0)]
        c = [finestra("10.0.0.1", 0, 4.0), finestra("10.0.0.3", 0, 5.0)]
        fusi = fusione.combina(b, c, "or", "TEST-OR", CONFIG)
        self.assertEqual(
            [allarme.ip for allarme in fusi],
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        )
        # La chiave presente in entrambe compare una sola volta.
        self.assertEqual(sum(1 for a in fusi if a.ip == "10.0.0.1"), 1)

    def test_chiave_diversa_non_si_fonde(self) -> None:
        # Stesso IP ma finestra spostata: chiavi diverse, nessuna intersezione.
        b = [finestra("10.0.0.1", 0, 2.0)]
        c = [finestra("10.0.0.1", 60, 4.0)]
        self.assertEqual(fusione.combina(b, c, "and", "T", CONFIG), [])
        self.assertEqual(len(fusione.combina(b, c, "or", "T", CONFIG)), 2)

    def test_allarme_fuso_conserva_estremi_feature_e_soglie(self) -> None:
        b = [finestra("10.0.0.1", 0, 2.5, {"n_richieste": 7.0}, soglia=1.25)]
        c = [finestra("10.0.0.1", 0, 4.0, {"path_mai_visti": 2}, soglia=0.75)]
        fuso = fusione.combina(b, c, "and", "TEST", CONFIG)[0]
        self.assertEqual(fuso.granularita, "finestra")
        self.assertEqual(fuso.timestamp_utc, fuso.finestra_end)
        self.assertEqual(fuso.finestra_start, BASE)
        self.assertEqual(fuso.finestra_end, BASE + timedelta(seconds=60))
        self.assertEqual(fuso.request_id, "")
        self.assertEqual(fuso.score, arrotonda_score(1.0, CONFIG))
        self.assertEqual(fuso.score, 1.0)
        self.assertEqual(fuso.features["b_score"], 2.5)
        self.assertEqual(fuso.features["c_score"], 4.0)
        self.assertEqual(fuso.features["b_features"], {"n_richieste": 7.0})
        self.assertEqual(fuso.features["c_features"], {"path_mai_visti": 2})
        self.assertEqual(fuso.features["n_componenti"], 2)
        self.assertEqual(fuso.valori_normali["b_valori_normali"], {"soglia": 1.25})
        self.assertEqual(fuso.valori_normali["c_valori_normali"], {"soglia": 0.75})

        # In OR una chiave presente solo in C ha un componente solo.
        solo_c = [
            a
            for a in fusione.combina(b, [finestra("10.0.0.9", 0, 9.0)], "or", "T", CONFIG)
            if a.ip == "10.0.0.9"
        ][0]
        self.assertEqual(solo_c.features["n_componenti"], 1)
        self.assertNotIn("b_score", solo_c.features)
        self.assertNotIn("b_valori_normali", solo_c.valori_normali)

    def test_politica_invalida_e_liste_vuote(self) -> None:
        with self.assertRaises(ValueError):
            fusione.combina([], [], "xor", "T", CONFIG)
        self.assertEqual(fusione.combina([], [], "and", "T", CONFIG), [])
        self.assertEqual(fusione.combina([], [], "or", "T", CONFIG), [])
        self.assertEqual(
            fusione.combina([finestra("10.0.0.1", 0, 1.0)], [], "and", "T", CONFIG),
            [],
        )

    def test_allarme_senza_estremi_errore(self) -> None:
        rotto = Allarme(
            tentativo="x",
            granularita="finestra",
            timestamp_utc=BASE,
            ip="10.0.0.1",
            request_id="",
            score=1.0,
            features={},
            valori_normali={},
        )
        with self.assertRaises(ValueError):
            fusione.combina([rotto], [], "or", "T", CONFIG)

    def test_ordine_deterministico(self) -> None:
        b = [finestra("10.0.0.2", 0, 1.0), finestra("10.0.0.1", 60, 1.0)]
        c = [finestra("10.0.0.1", 60, 1.0), finestra("10.0.0.1", 0, 1.0)]
        primo = fusione.combina(b, c, "or", "T", CONFIG)
        secondo = fusione.combina(list(reversed(b)), list(reversed(c)), "or", "T", CONFIG)
        self.assertEqual(primo, secondo)
        self.assertEqual(
            [(a.ip, a.finestra_start) for a in primo],
            [
                ("10.0.0.1", BASE),
                ("10.0.0.1", BASE + timedelta(seconds=60)),
                ("10.0.0.2", BASE),
            ],
        )


class TestHarnessFusione(unittest.TestCase):
    def test_registrazione_14_rilevatori(self) -> None:
        nomi = [nome for nome, _, _ in valuta_strategie._RILEVATORI]
        self.assertEqual(len(nomi), 14)
        for nome in ("BC-AND", "BC-OR", "BC-prog-AND", "BC-prog-OR"):
            self.assertIn(nome, nomi)
        spiegabili = {
            nome: spiegabile
            for nome, _, spiegabile in valuta_strategie._RILEVATORI
        }
        for nome in ("BC-AND", "BC-OR", "BC-prog-AND", "BC-prog-OR"):
            self.assertFalse(spiegabili[nome])

    def test_rilevatori_fusi_usano_b_e_c_con_nome_giusto(self) -> None:
        allarme = finestra("10.0.0.1", 0, 1.0)
        with (
            patch.object(tentativo_b_iforest, "rileva", return_value=[allarme]),
            patch.object(tentativo_c_sequenze, "rileva", return_value=[allarme]),
        ):
            fusi_and = fusione.rileva_bc_and([], [], [], CONFIG)
            fusi_or = fusione.rileva_bc_or([], [], [], CONFIG)
        self.assertEqual(len(fusi_and), 1)
        self.assertEqual(fusi_and[0].tentativo, "BC-AND")
        self.assertEqual(len(fusi_or), 1)
        self.assertEqual(fusi_or[0].tentativo, "BC-OR")


if __name__ == "__main__":
    unittest.main()
