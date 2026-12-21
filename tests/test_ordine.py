#!/usr/bin/env python3
"""Test mirati alla sequenza e progressione del flusso: prerequisiti, regressioni, determinismo.

Usa solo sessioni sintetiche: nessuna lettura di data/ reali.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any

from esperimenti import ordine, valuta_strategie

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
CONFIG: dict[str, str] = {
    "WINDOW_SIZE_SEC": "60",
    "TC_VAL_PERCENTILE": "99.5",
    "SCORE_DECIMAL_PLACES": "4",
    "T0_MAD_K": "5.0",
    "C_ORDER_SUPPORT": "0.6",
    "C_ORDER_TOLERANCE": "2",
    "C_ORDER_MIN_INTERIOR": "2",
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

# Seconda catena indipendente X→Y: così Y viola i prerequisiti anche dopo
# un prefisso pulito di A, permettendo tassi diversi a parità di violazioni.
TRAIN_RATE = TRAIN + eventi([(0, "X"), (1, "Y")], "10.0.0.3") + eventi(
    [(0, "X"), (1, "Y")], "10.0.0.4"
)


class TestOrdine(unittest.TestCase):
    """Verifiche sull'ordine parziale appreso e sulle due deviazioni."""

    def test_prerequisito_violato(self) -> None:
        modello = ordine.apprendi_ordine(TRAIN, CONFIG)
        self.assertEqual(modello["prereq"]["B"], ("A",))
        stato = ordine.stato_sessione()
        # B arriva con visti vuoto: il suo precursore A non è mai comparso.
        self.assertEqual(
            ordine.osserva(stato, "B", modello, CONFIG),
            {"prereq_violazione": 1, "regressione": 0},
        )

    def test_regressione_solo_su_prima_visita(self) -> None:
        modello = ordine.apprendi_ordine(TRAIN, CONFIG)
        stato = ordine.stato_sessione()
        ordine.osserva(stato, "E", modello, CONFIG)  # rango 4
        # A torna indietro di 4 > C_ORDER_TOLERANCE (2): regressione.
        self.assertEqual(
            ordine.osserva(stato, "A", modello, CONFIG),
            {"prereq_violazione": 0, "regressione": 1},
        )
        # Ripetere A non è una seconda inversione d'ordine.
        self.assertEqual(
            ordine.osserva(stato, "A", modello, CONFIG),
            {"prereq_violazione": 0, "regressione": 0},
        )

    def test_ordine_parziale_non_ngramma(self) -> None:
        modello = ordine.apprendi_ordine(TRAIN, CONFIG)
        sequenze = [
            [(0, "A"), (1, "B"), (2, "C"), (3, "D"), (4, "E")],
            [
                (0, "A"), (1, "X"), (2, "B"), (3, "Y"), (4, "B"),
                (5, "C"), (6, "Z"), (7, "D"), (8, "E"),
            ],
            # A→C e C→B sono bigrammi mai visti in train, ma l'ordine
            # parziale A≺B≺C≺D≺E è rispettato: nessuna deviazione.
            [(0, "A"), (1, "C"), (2, "B"), (3, "E"), (4, "D")],
        ]
        for sequenza in sequenze:
            stato = ordine.stato_sessione()
            totale = {"prereq_violazione": 0, "regressione": 0}
            for _, path in sequenza:
                deviazione = ordine.osserva(stato, path, modello, CONFIG)
                for chiave in totale:
                    totale[chiave] += deviazione[chiave]
            self.assertEqual(
                totale, {"prereq_violazione": 0, "regressione": 0}, sequenza
            )

    def test_soglia_calibrata_su_val_non_test(self) -> None:
        # Stesso test sporco: cambia solo val. Con val sporco la soglia è 1
        # e il test non allarma; con val pulito la soglia è 0 e allarma.
        test = [
            evento
            for indirizzo in ("10.4.0.1", "10.4.0.2")
            for evento in eventi([(0, "E")], indirizzo)
        ]
        val_sporco = [
            evento
            for indirizzo in ("10.5.0.1", "10.5.0.2")
            for evento in eventi([(0, "E")], indirizzo)
        ]
        val_pulito = [
            evento
            for indirizzo in ("10.6.0.1", "10.6.0.2")
            for evento in eventi([(0, "A")], indirizzo)
        ]
        self.assertEqual(ordine.rileva(TRAIN, val_sporco, test, CONFIG), [])
        allarmi = ordine.rileva(TRAIN, val_pulito, test, CONFIG)
        self.assertEqual(len(allarmi), 2)
        self.assertTrue(
            all(
                allarme.tentativo == "C-ordine"
                and allarme.features == {"prereq_violazioni": 1, "regressioni": 0}
                for allarme in allarmi
            )
        )

    def test_variante_con_tasso_separa_volume(self) -> None:
        val = [
            evento
            for indirizzo in ("10.7.0.1", "10.7.0.2")
            for evento in eventi([(0, "A"), (1, "A"), (2, "A"), (3, "A"), (4, "A")], indirizzo)
        ]
        test = eventi([(secondo, "A") for secondo in range(30)], "10.8.0.1")
        # Ordine rispettato: la variante pura non allarma.
        self.assertEqual(ordine.rileva(TRAIN, val, test, CONFIG), [])
        allarmi = ordine.rileva_con_tasso(TRAIN, val, test, CONFIG)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].features["prereq_violazioni"], 0)
        self.assertEqual(allarmi[0].features["regressioni"], 0)
        self.assertGreater(allarmi[0].features["tasso_deviante"], 0)
        self.assertEqual(allarmi[0].tentativo, "C-ordine+tasso")

    def test_tasso_non_cresce_con_la_lunghezza(self) -> None:
        modello = ordine.apprendi_ordine(TRAIN_RATE, CONFIG)
        # Stesso errore (Y senza X) in tre sessioni: cambia solo il numero di
        # richieste. Il conteggio assoluto è 1 ovunque, il tasso no.
        sessioni = [
            ([(0, "A"), (1, "A"), (2, "A"), (3, "Y")], "10.10.0.1"),
            ([(s, "A") for s in range(10)] + [(10, "Y")], "10.10.0.2"),
            ([(s, "A") for s in range(50)] + [(50, "Y")], "10.10.0.3"),
        ]
        tassi = []
        for sequenza, ip in sessioni:
            dati = ordine._tassi_violazioni(eventi(sequenza, ip), modello, CONFIG)[
                (BASE + timedelta(seconds=60), ip)
            ]
            self.assertEqual(dati["violazioni"], 1)
            tassi.append(dati)
        self.assertEqual([d["richieste"] for d in tassi], [4, 11, 51])
        self.assertEqual(tassi[0]["tasso_violazioni"], 0.25)
        self.assertEqual(tassi[1]["tasso_violazioni"], 0.0909)
        self.assertEqual(tassi[2]["tasso_violazioni"], 0.0196)
        self.assertTrue(
            tassi[0]["tasso_violazioni"]
            > tassi[1]["tasso_violazioni"]
            > tassi[2]["tasso_violazioni"]
        )

    def test_rate_soglia_da_val(self) -> None:
        test = [
            evento
            for indirizzo in ("10.11.0.1", "10.11.0.2")
            for evento in eventi([(0, "A"), (1, "Y")], indirizzo)
        ]
        val_alto = [
            evento
            for indirizzo in ("10.12.0.1", "10.12.0.2")
            for evento in eventi([(0, "A"), (1, "Y")], indirizzo)
        ]
        val_basso = [
            evento
            for indirizzo in ("10.13.0.1", "10.13.0.2")
            for evento in eventi([(0, "A"), (1, "A")], indirizzo)
        ]
        # Stesso test: alzando solo val la soglia sale e non allarma più.
        self.assertEqual(ordine.rileva_rate(TRAIN_RATE, val_alto, test, CONFIG), [])
        allarmi = ordine.rileva_rate(TRAIN_RATE, val_basso, test, CONFIG)
        self.assertEqual(len(allarmi), 2)
        self.assertTrue(
            all(
                allarme.tentativo == "C-ordine-rate"
                and allarme.features == {
                    "tasso_violazioni": 0.5,
                    "violazioni": 1,
                    "richieste": 2,
                }
                for allarme in allarmi
            )
        )

    def test_rate_con_tasso(self) -> None:
        val = eventi([(0, "A"), (1, "A")], "10.14.0.1")
        test = eventi([(secondo, "A") for secondo in range(30)], "10.14.0.2")
        self.assertEqual(ordine.rileva_rate(TRAIN, val, test, CONFIG), [])
        allarmi = ordine.rileva_rate_con_tasso(TRAIN, val, test, CONFIG)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].tentativo, "C-ordine-rate+tasso")
        self.assertEqual(allarmi[0].features["tasso_violazioni"], 0.0)
        self.assertGreater(allarmi[0].features["tasso_deviante"], 0)

    def test_progressione_sessione_normale_esce(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.1")
        normale = eventi([(0, "A"), (1, "B"), (2, "C")], "10.21.0.1")
        # Due interni distinti (B, C): la sessione esce nella prima finestra.
        punteggi = ordine._punteggi_progressione(
            normale, {"B", "C", "D", "E"}, CONFIG
        )
        self.assertEqual(
            punteggi[(BASE + timedelta(seconds=60), "10.21.0.1")],
            {"secondi_in_ingresso": 0.0, "interni_distinti": 2},
        )
        self.assertEqual(ordine.rileva_progressione(TRAIN, val, normale, CONFIG), [])

    def test_progressione_sessione_bloccata_in_ingresso(self) -> None:
        val = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.1")
        bloccata = eventi([(0, "A"), (1, "A"), (2, "A")], "10.21.0.2")
        allarmi = ordine.rileva_progressione(TRAIN, val, bloccata, CONFIG)
        self.assertEqual(len(allarmi), 1)
        allarme = allarmi[0]
        self.assertEqual(allarme.tentativo, "C-progressione")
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
        config_tre = {**CONFIG, "C_ORDER_MIN_INTERIOR": "3"}
        # Con due interni esce solo con k=2; con k=3 resta in ingresso.
        self.assertEqual(ordine.rileva_progressione(TRAIN, val, test, CONFIG), [])
        allarmi = ordine.rileva_progressione(TRAIN, val, test, config_tre)
        self.assertEqual(len(allarmi), 1)
        self.assertEqual(allarmi[0].valori_normali["min_interni"], 3)
        self.assertEqual(allarmi[0].features["interni_distinti"], 2)

    def test_progressione_soglia_da_val(self) -> None:
        test = eventi([(0, "A"), (1, "A"), (2, "A")], "10.21.0.4")
        val_normale = eventi([(0, "A"), (1, "B"), (2, "C")], "10.20.0.3")
        val_bloccata = eventi([(0, "A"), (1, "A")], "10.20.0.4")
        # Cambia solo val: la soglia sale a 60 e lo stesso test non allarma.
        self.assertEqual(
            len(ordine.rileva_progressione(TRAIN, val_normale, test, CONFIG)), 1
        )
        self.assertEqual(ordine.rileva_progressione(TRAIN, val_bloccata, test, CONFIG), [])

    def test_progressione_visti_persistono_tra_finestre(self) -> None:
        # Uscita nella prima finestra: le successive restano a zero anche se
        # la sessione continua, perchè lo stato visti[ip] non si azzera.
        sessione = eventi(
            [(0, "A"), (1, "B"), (2, "C"), (70, "A"), (130, "A")],
            "10.21.0.5",
        )
        punteggi = ordine._punteggi_progressione(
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
            ordine.rileva_progressione(TRAIN, [], test, CONFIG)

    def test_determinismo(self) -> None:
        val = eventi([(0, "A")], "10.9.0.1")
        test = eventi([(0, "E"), (1, "A")], "10.9.0.2")
        self.assertEqual(
            ordine.apprendi_ordine(TRAIN, CONFIG),
            ordine.apprendi_ordine(TRAIN, CONFIG),
        )
        self.assertEqual(
            ordine.rileva(TRAIN, val, test, CONFIG),
            ordine.rileva(TRAIN, val, test, CONFIG),
        )
        self.assertEqual(
            ordine.rileva_con_tasso(TRAIN, val, test, CONFIG),
            ordine.rileva_con_tasso(TRAIN, val, test, CONFIG),
        )
        self.assertEqual(
            ordine.rileva_rate(TRAIN, val, test, CONFIG),
            ordine.rileva_rate(TRAIN, val, test, CONFIG),
        )
        self.assertEqual(
            ordine.rileva_rate_con_tasso(TRAIN, val, test, CONFIG),
            ordine.rileva_rate_con_tasso(TRAIN, val, test, CONFIG),
        )
        self.assertEqual(
            ordine.rileva_progressione(TRAIN, val, test, CONFIG),
            ordine.rileva_progressione(TRAIN, val, test, CONFIG),
        )

    def test_registrazione_harness(self) -> None:
        nomi = [nome for nome, _, _ in valuta_strategie._RILEVATORI]
        self.assertIn("C-ordine", nomi)
        self.assertIn("C-ordine+tasso", nomi)
        self.assertIn("C-ordine-rate", nomi)
        self.assertIn("C-ordine-rate+tasso", nomi)
        self.assertIn("C-progressione", nomi)
        self.assertEqual(len(nomi), 14)


if __name__ == "__main__":
    unittest.main()
