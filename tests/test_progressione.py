#!/usr/bin/env python3
"""Test mirati alla progressione: uscita dall'ingresso, soglia da val, determinismo.

Usa solo sessioni sintetiche: nessuna lettura di data/ reali.
"""
from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta
from typing import Any

from src.esperimento.rilevatori import progressione

BASE = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG: dict[str, str] = {
    "WINDOW_SIZE_SEC": "60",
    "PROGRESSIONE_VAL_PERCENTILE": "99.5",
    "SCORE_DECIMAL_PLACES": "4",
    "PROGRESSIONE_MIN_INTERIOR": "2",
}


def eventi(seq: list[tuple[int, str]], ip: str) -> list[dict[str, Any]]:
    """Eventi sintetici (secondi, path) per un IP; ip è solo chiave di gruppo."""
    return [
        {
            "timestamp_utc": BASE + timedelta(seconds=secondo),
            "path": path,
            "request_id": f"{ip}-{indice}",
            "ip": ip,
            "user_agent": "ua-sintetico",
        }
        for indice, (secondo, path) in enumerate(seq)
    ]


# Due sessioni identiche A→B→C→D→E: ogni precursore ha supporto 1.0 e i
# ranghi di prima comparsa sono 0,1,2,3,4.
TRAIN = eventi(
    [(0, "A"), (1, "B"), (2, "C"), (3, "D"), (4, "E")], "10.0.0.1"
) + eventi(
    [(0, "A"), (1, "B"), (2, "C"), (3, "D"), (4, "E")], "10.0.0.2"
)


class TestProgressione(unittest.TestCase):
    """Verifiche sul tempo trascorso in fase d'ingresso e sulla soglia."""

    def test_progressione_sessione_normale_esce(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.1")
        normale = eventi([(0, "A"), (1, "B"), (2, "C")], "10.21.0.1")
        # Due interni distinti (B, C): la sessione esce nella prima finestra.
        punteggi = progressione.punteggi_progressione(
            normale, {"B", "C", "D", "E"}, CONFIG
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=60), "10.21.0.1")],
            {"secondi_in_ingresso": 0.0, "interni_distinti": 2},
        )
        self.assertEqual(
            progressione.rileva_progressione(TRAIN, val, normale, CONFIG), []
        )

    def test_progressione_sessione_bloccata_in_ingresso(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.1")
        bloccata = eventi([(0, "A"), (1, "A"), (2, "A")], "10.21.0.2")
        allarmi = progressione.rileva_progressione(TRAIN, val, bloccata, CONFIG)
        self.assertEqual(len(allarmi), 1)
        allarme = allarmi[0]
        self.assertEqual(allarme.tentativo, "progressione")
        self.assertEqual(allarme.granularita, "finestra")
        self.assertEqual(allarme.ip, "10.21.0.2")
        self.assertEqual(allarme.score, 60.0)
        self.assertEqual(
            allarme.features, {"secondi_in_ingresso": 60.0, "interni_distinti": 0}
        )
        self.assertEqual(
            allarme.valori_normali, {"soglia": 0.0, "min_interni": 2}
        )
        self.assertEqual(allarme.finestra_start, BASE)
        self.assertEqual(allarme.finestra_end, BASE + timedelta(seconds=60))

    def test_progressione_min_interni_da_config(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C"), (3, "D")], "10.20.0.2")
        test = eventi([(0, "A"), (1, "B"), (2, "C")], "10.21.0.3")
        config_tre = {**CONFIG, "PROGRESSIONE_MIN_INTERIOR": "3"}
        # Con due interni esce solo con k=2; con k=3 resta in ingresso.
        self.assertEqual(
            progressione.rileva_progressione(TRAIN, val, test, CONFIG), []
        )
        allarmi = progressione.rileva_progressione(TRAIN, val, test, config_tre)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].valori_normali["min_interni"], 3)
        self.assertEqual(allarmi[0].features["interni_distinti"], 2)

    def test_progressione_soglia_da_val(self) -> None:
        test = eventi([(0, "A"), (1, "A"), (2, "A")], "10.21.0.4")
        val_normale = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.3")
        val_bloccata = eventi([(0, "A"), (1, "A")], "10.20.0.4")
        # Cambia solo val: la soglia sale a 60 e lo stesso test non allarma.
        self.assertEqual(
            len(progressione.rileva_progressione(TRAIN, val_normale, test, CONFIG)),
            1,
        )
        self.assertEqual(
            progressione.rileva_progressione(TRAIN, val_bloccata, test, CONFIG),
            [],
        )

    def test_progressione_visti_persistono_tra_finestre(self) -> None:
        # Uscita nella prima finestra: le successive restano a zero anche se
        # la sessione continua, perchè lo stato visti[ip] non si azzera.
        sessione = eventi(
            [(0, "A"), (1, "B"), (2, "C"), (70, "A"), (130, "A")],
            "10.21.0.5",
        )
        punteggi = progressione.punteggi_progressione(
            sessione, {"B", "C", "D", "E"}, CONFIG
        )
        for secondi in (60, 120, 180):
            self.assertEqual(
                punteggi[(BASE + timedelta(seconds=secondi), "10.21.0.5")],
                {"secondi_in_ingresso": 0.0, "interni_distinti": 2},
            )

    def test_progressione_val_vuota_errore(self) -> None:
        test = eventi([(0, "A")], "10.21.0.6")
        with self.assertRaises(ValueError):
            progressione.rileva_progressione(TRAIN, [], test, CONFIG)

    def test_determinismo(self) -> None:
        val = eventi([(0, "A")], "10.9.0.1")
        test = eventi([(0, "E"), (1, "A")], "10.9.0.2")
        self.assertEqual(
            progressione.punteggi_progressione(test, {"B", "C", "D", "E"}, CONFIG),
            progressione.punteggi_progressione(test, {"B", "C", "D", "E"}, CONFIG),
        )
        self.assertEqual(
            progressione.rileva_progressione(TRAIN, val, test, CONFIG),
            progressione.rileva_progressione(TRAIN, val, test, CONFIG),
        )


if __name__ == "__main__":
    unittest.main()
