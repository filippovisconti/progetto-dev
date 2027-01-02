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
    "PROGRESSIONE_MIN_INTERIOR": "1",
    "PROGRESSIONE_SESSION_GAP_SEC": "300",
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

    def test_apprendi_flusso_ingressi_per_sessione(self) -> None:
        train = eventi([(0, "A"), (1, "B"), (2, "C")], "10.0.0.1") + eventi(
            [(0, "B"), (1, "C"), (2, "D")], "10.0.0.2"
        )
        ingressi, normali = progressione.apprendi_flusso(train, CONFIG)
        # Un path è di ingresso solo se in train compare esclusivamente come
        # primo evento: B apre la seconda sessione ma è anche interno della prima.
        self.assertEqual(ingressi, ["A"])
        self.assertEqual(normali, ["A", "B", "C", "D"])

    def test_apprendi_flusso_sessione_dopo_gap(self) -> None:
        gap = int(CONFIG["PROGRESSIONE_SESSION_GAP_SEC"])
        train = eventi(
            [(0, "A"), (1, "B"), (gap + 2, "C"), (gap + 3, "D")], "10.0.0.1"
        )
        ingressi, normali = progressione.apprendi_flusso(train, CONFIG)
        self.assertEqual(ingressi, ["A", "C"])
        self.assertEqual(normali, ["A", "B", "C", "D"])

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
            allarme.valori_normali, {"soglia": 0.0, "min_interni": 1}
        )
        self.assertEqual(allarme.finestra_start, BASE)
        self.assertEqual(allarme.finestra_end, BASE + timedelta(seconds=60))

    def test_progressione_min_interni_da_config(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C"), (3, "D")], "10.20.0.2")
        test = eventi([(0, "A"), (1, "B"), (2, "C")], "10.21.0.3")
        config_tre = {**CONFIG, "PROGRESSIONE_MIN_INTERIOR": "3"}
        # Con un interno esce con il default; con k=3 resta in ingresso.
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

    def test_progressione_nuova_sequenza_dopo_uscita(self) -> None:
        # Dopo un percorso interno la fase d'ingresso finisce, ma un nuovo tratto
        # di path non interni riapre una sequenza d'ingresso nella stessa sessione.
        sessione = eventi(
            [(0, "A"), (1, "B"), (2, "C"), (70, "A"), (130, "A")],
            "10.21.0.5",
        )
        punteggi = progressione.punteggi_progressione(
            sessione, {"B", "C", "D", "E"}, CONFIG
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=60), "10.21.0.5")],
            {"secondi_in_ingresso": 0.0, "interni_distinti": 2},
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=120), "10.21.0.5")],
            {"secondi_in_ingresso": 50.0, "interni_distinti": 2},
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=180), "10.21.0.5")],
            {"secondi_in_ingresso": 110.0, "interni_distinti": 2},
        )

    def test_progressione_un_path_interno_basta(self) -> None:
        # Regressione P2: un solo path interno normale (es. /favicon.ico) deve
        # far uscire dall'ingresso, senza coda di minuti con min_interni=2.
        sessione = eventi(
            [(0, "A"), (10, "F"), (70, "A"), (130, "A")], "10.21.0.7"
        )
        punteggi = progressione.punteggi_progressione(sessione, {"F"}, CONFIG)
        attesi = {60: 0.0, 120: 50.0, 180: 110.0}
        for secondi, atteso in attesi.items():
            voce = punteggi[(BASE + timedelta(seconds=secondi), "10.21.0.7")]
            self.assertEqual(voce["secondi_in_ingresso"], atteso)
            self.assertEqual(voce["interni_distinti"], 1)
        con_due = {**CONFIG, "PROGRESSIONE_MIN_INTERIOR": "2"}
        vecchi = progressione.punteggi_progressione(sessione, {"F"}, con_due)
        self.assertEqual(
            vecchi[(BASE + timedelta(seconds=120), "10.21.0.7")][
                "secondi_in_ingresso"
            ],
            120.0,
        )

    def test_progressione_reset_sessione_per_inattivita(self) -> None:
        sessione = eventi(
            [(0, "A"), (10, "B"), (400, "A"), (410, "A")], "10.21.0.8"
        )
        punteggi = progressione.punteggi_progressione(sessione, {"B"}, CONFIG)
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=60), "10.21.0.8")],
            {"secondi_in_ingresso": 0.0, "interni_distinti": 1},
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=420), "10.21.0.8")],
            {"secondi_in_ingresso": 20.0, "interni_distinti": 0},
        )

    def test_progressione_gap_sessione_non_valido(self) -> None:
        sessione = eventi([(0, "A")], "10.21.0.9")
        with self.assertRaises(ValueError):
            progressione.punteggi_progressione(
                sessione,
                {"B"},
                {**CONFIG, "PROGRESSIONE_SESSION_GAP_SEC": "0"},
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
