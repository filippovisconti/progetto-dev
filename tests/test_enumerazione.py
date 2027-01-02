"""Controlli P1 sul componente di enumerazione: template, valori distinti, guardia."""
from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from src.esperimento.formattazione import formatta_metrica
from src.esperimento.rilevatori import enumerazione
from src.esperimento.rilevatori.comuni import Allarme, calibra_soglia
from src.esperimento.valutazione.dati import ContestoRun
from src.esperimento.valutazione.soglie import filtra_candidati, scegli_punto_operativo

BASE = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG = {
    "WINDOW_SIZE_SEC": "60",
    "SCORE_DECIMAL_PLACES": "4",
    "MAX_FALSE_INCIDENTS_PER_HOUR": "1.0",
    "INCIDENT_GAP_SEC": "300",
}


def evento(
    secondi: int,
    path: str,
    ip: str = "10.0.0.1",
    *,
    request_id: str | None = None,
    status: int = 200,
    method: str = "GET",
    query_pairs: list[tuple[str, str]] | None = None,
) -> dict[str, object]:
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondi),
        "ip": ip,
        "path": path,
        "method": method,
        "request_id": request_id or f"{ip}-{secondi}-{path}",
        "query_pairs": query_pairs or [],
        "status": status,
    }


def allarme_enumerazione(
    score: float, ip: str = "10.0.0.1", componente: str = "enumerazione"
) -> Allarme:
    fine = BASE + timedelta(seconds=60)
    return Allarme(
        tentativo="03_hybrid",
        granularita="finestra",
        timestamp_utc=fine,
        ip=ip,
        request_id="",
        score=score,
        features={"componente": componente},
        valori_normali={},
        finestra_start=fine - timedelta(seconds=60),
        finestra_end=fine,
    )


class EnumerazioneTest(unittest.TestCase):
    def test_normalizza_path_numerico_in_template(self) -> None:
        self.assertEqual(
            enumerazione.normalizza_path("/rest/basket/123"),
            "/rest/basket/{n}",
        )
        self.assertEqual(
            enumerazione.normalizza_path("/rest/products/34/reviews"),
            "/rest/products/{n}/reviews",
        )
        self.assertEqual(
            enumerazione.normalizza_path("/api/BasketItems/42"),
            "/api/BasketItems/{n}",
        )
        self.assertEqual(
            enumerazione.normalizza_path("/static/app.js"), "/static/app.js"
        )

    def test_conteggio_valori_distinti_e_template_nuovi(self) -> None:
        train = [
            evento(0, "/rest/basket/1"),
            evento(1, "/rest/products/3"),
        ]
        template_train = enumerazione.impara_template(train)
        self.assertEqual(
            template_train,
            {"/rest/basket/{n}", "/rest/products/{n}"},
        )
        events = [
            evento(0, "/rest/basket/1"),
            evento(1, "/rest/basket/2"),
            evento(2, "/rest/basket/3"),
            evento(3, "/scan/unknown"),
        ]
        risultati = enumerazione.punteggi_finestra(events, template_train, CONFIG)
        self.assertEqual(
            list(risultati), [(BASE + timedelta(seconds=60), "10.0.0.1")]
        )
        voce = risultati[(BASE + timedelta(seconds=60), "10.0.0.1")]
        self.assertEqual(voce["template_piu_enumerato"], "/rest/basket/{n}")
        self.assertEqual(voce["valori_distinti_template"], 3)
        self.assertEqual(voce["template_sconosciuti"], 1)
        self.assertEqual(voce["punteggio"], 4.0)
        self.assertEqual(voce["path_esempio"], "/rest/basket/1")

    def test_valori_distinti_parametro_query_numerici_normalizzati(self) -> None:
        train = [evento(0, "/rest/products/search", query_pairs=[("q", "admin")])]
        template_train = enumerazione.impara_template(train)
        events = [
            evento(0, "/rest/products/search", query_pairs=[("q", "admin")]),
            evento(1, "/rest/products/search", query_pairs=[("q", "test")]),
            evento(2, "/rest/products/search", query_pairs=[("q", "999")]),
            evento(3, "/rest/products/search", query_pairs=[("q", "1000")]),
        ]
        voce = enumerazione.punteggi_finestra(events, template_train, CONFIG)[
            (BASE + timedelta(seconds=60), "10.0.0.1")
        ]
        # 1 template + 3 valori distinti (admin, test, {n}): 999 e 1000 collassano.
        self.assertEqual(voce["valori_distinti_parametro"], 3)
        self.assertEqual(voce["parametro_piu_enumerato"], "/rest/products/search?q")
        self.assertEqual(voce["template_sconosciuti"], 0)
        self.assertEqual(voce["punteggio"], 4.0)

    def test_componente_senza_positivi_su_cal_disabilitato(self) -> None:
        contesto = ContestoRun(
            run="cal", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        cal = [
            allarme_enumerazione(0.0, componente="enumerazione"),
            allarme_enumerazione(0.0, componente="rate"),
        ]
        punto = scegli_punto_operativo(cal, contesto, CONFIG)
        self.assertEqual(
            punto["soglie"],
            {"enumerazione": float("inf"), "rate": float("inf")},
        )
        test = [allarme_enumerazione(0.5, componente="rate")]
        self.assertEqual(filtra_candidati(test, punto["soglie"]), [])
        self.assertEqual(formatta_metrica(float("inf")), "disabilitato")

    def test_un_solo_id_e_401_isolato_non_allarmano(self) -> None:
        train = [evento(0, "/rest/basket/1")]
        vocabolario = enumerazione.impara_vocabolario(train)
        val = [evento(0, "/rest/basket/7", status=401)]
        test = [evento(0, "/rest/basket/8", status=401)]
        val_score = next(
            iter(
                enumerazione.punteggi_finestra(val, vocabolario, CONFIG).values()
            )
        )["punteggio"]
        test_score = next(
            iter(
                enumerazione.punteggi_finestra(test, vocabolario, CONFIG).values()
            )
        )["punteggio"]
        # Un 401 isolato (un solo evento, un solo ID) è normale rumore: il
        # punteggio resta sotto la soglia calibrata sull'analogo di cal.
        self.assertEqual(val_score, 2.5)
        self.assertEqual(test_score, 2.5)
        soglia = calibra_soglia([val_score], 99.5)
        self.assertLessEqual(test_score, soglia)

    def test_id_crescenti_lenti_usano_la_memoria_breve(self) -> None:
        train = [evento(0, "/rest/basket/1")]
        vocabolario = enumerazione.impara_vocabolario(train)
        events = [
            evento(0, "/rest/basket/1"),
            evento(60, "/rest/basket/2"),
            evento(120, "/rest/basket/3"),
        ]
        completo = enumerazione.punteggi_finestra(events, vocabolario, CONFIG)
        fine = BASE + timedelta(seconds=180)
        voce = completo[(fine, "10.0.0.1")]
        self.assertEqual(voce["id_numerici_distinti"], 3)
        self.assertEqual(voce["contributo_id"], 3.0)
        self.assertEqual(voce["template_sconosciuti"], 0)
        # Con memoria di una sola finestra il terzo ID sarebbe isolato.
        corta = enumerazione.punteggi_finestra(
            events,
            vocabolario,
            {**CONFIG, "ENUMERAZIONE_ID_HISTORY_WINDOWS": "1"},
        )
        self.assertEqual(corta[(fine, "10.0.0.1")]["id_numerici_distinti"], 1)
        # Causalità: le finestre passate e sufficienti bastano a determinare il
        # punteggio corrente (nessuna influenza del futuro).
        parziale = enumerazione.punteggi_finestra(events[:2], vocabolario, CONFIG)
        self.assertEqual(parziale[(BASE + timedelta(seconds=120), "10.0.0.1")],
                         completo[(BASE + timedelta(seconds=120), "10.0.0.1")])

    def test_coppia_metodo_template_sconosciuta_o_rara(self) -> None:
        train = [
            evento(i, "/api/BasketItems/1", method="GET") for i in range(9)
        ] + [evento(9, "/api/BasketItems/1", method="DELETE")]
        vocabolario = enumerazione.impara_vocabolario(train)
        comune = evento(0, "/api/BasketItems/2", method="GET")
        rara = evento(0, "/api/BasketItems/2", method="DELETE")
        sconosciuta = evento(0, "/api/BasketItems/2", method="PATCH")

        def voce(ev: dict[str, object]) -> dict[str, object]:
            return next(
                iter(
                    enumerazione.punteggi_finestra(
                        [ev], vocabolario, CONFIG
                    ).values()
                )
            )

        v_comune, v_rara, v_sconosciuta = voce(comune), voce(rara), voce(sconosciuta)
        self.assertLess(v_comune["contributo_metodo"], v_rara["contributo_metodo"])
        self.assertLess(v_rara["contributo_metodo"], v_sconosciuta["contributo_metodo"])
        self.assertEqual(v_rara["contributo_metodo"], 0.5)
        self.assertEqual(v_sconosciuta["contributo_metodo"], 1.0)
        self.assertEqual(v_rara["coppie_metodo_sconosciute"], 0)
        self.assertEqual(v_sconosciuta["coppie_metodo_sconosciute"], 1)
        self.assertEqual(
            v_sconosciuta["metodo_piu_anomalo"], "PATCH /api/BasketItems/{n}"
        )

    def test_picco_401_403_404_concentrato_e_404_normale(self) -> None:
        train = [evento(0, "/rest/products/1", status=200)]
        vocabolario = enumerazione.impara_vocabolario(train)
        val = [
            evento(60 * i, "/rest/products/1", status=404) for i in range(1, 5)
        ]
        val_scores = [
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                val, vocabolario, CONFIG
            ).values()
        ]
        soglia = calibra_soglia(val_scores, 99.5)
        normale = [
            evento(60 * i, "/rest/products/2", status=404) for i in range(1, 5)
        ]
        normale_scores = [
            voce["punteggio"]
            for voce in enumerazione.punteggi_finestra(
                normale, vocabolario, CONFIG
            ).values()
        ]
        # Ogni 404 isolato in una finestra diversa resta sotto la soglia di cal.
        self.assertTrue(all(score <= soglia for score in normale_scores))
        picco_events = [
            evento(i, "/rest/products/2", status=status)
            for i, status in enumerate([401, 403, 404, 401, 403])
        ]
        picco = next(
            iter(
                enumerazione.punteggi_finestra(
                    picco_events, vocabolario, CONFIG
                ).values()
            )
        )
        self.assertEqual(picco["esiti_sospetti"], 5)
        self.assertEqual(picco["template_esiti"], "/rest/products/{n}")
        self.assertEqual(picco["contributo_esiti"], 5.0)
        self.assertGreater(picco["punteggio"], soglia)
        # Il 404 normale "distrutto" appreso in train non è un attacco: conta
        # solo l'eccesso oltre la quota appresa (2/10 = 0.2 per richiesta).
        train_404 = [
            evento(i, "/rest/basket/1", status=200) for i in range(8)
        ] + [evento(i + 8, "/rest/basket/1", status=404) for i in range(2)]
        vocab_404 = enumerazione.impara_vocabolario(train_404)
        finestra = [
            evento(i, "/rest/basket/2", status=status)
            for i, status in enumerate([200, 200, 200, 200, 404])
        ]
        voce_normale = next(
            iter(
                enumerazione.punteggi_finestra(
                    finestra, vocab_404, CONFIG
                ).values()
            )
        )
        self.assertEqual(voce_normale["contributo_esiti"], 0.0)

    def test_vocabolario_appreso_solo_da_train(self) -> None:
        train = [evento(0, "/api/Products")]
        vocabolario = enumerazione.impara_vocabolario(train)
        coppie_prima = dict(vocabolario.coppie_metodo_template)
        esiti_prima = dict(vocabolario.esiti_template)
        events = [evento(0, "/api/Products", method="DELETE", status=404)]
        enumerazione.punteggi_finestra(events, vocabolario, CONFIG)
        self.assertEqual(vocabolario.coppie_metodo_template, coppie_prima)
        self.assertEqual(vocabolario.esiti_template, esiti_prima)
        self.assertNotIn(("DELETE", "/api/Products"), vocabolario.coppie_metodo_template)

    def test_determinismo_con_nuovi_segnali(self) -> None:
        train = [evento(0, "/rest/basket/1")]
        vocabolario = enumerazione.impara_vocabolario(train)
        events = [
            evento(0, "/rest/basket/1", method="GET", status=200),
            evento(1, "/rest/basket/2", method="DELETE", status=404),
            evento(2, "/rest/basket/3", method="PATCH", status=401),
        ]
        self.assertEqual(
            enumerazione.punteggi_finestra(events, vocabolario, CONFIG),
            enumerazione.punteggi_finestra(
                list(reversed(events)), vocabolario, CONFIG
            ),
        )

    def test_determinismo_e_una_finestra_per_ip(self) -> None:
        train = [evento(0, "/rest/basket/1")]
        template_train = enumerazione.impara_template(train)
        events = [
            evento(0, "/rest/basket/1", ip="10.0.0.1"),
            evento(1, "/rest/basket/2", ip="10.0.0.1"),
            evento(2, "/rest/basket/3", ip="10.0.0.2"),
            evento(3, "/rest/basket/4", ip="10.0.0.2"),
        ]
        primo = enumerazione.punteggi_finestra(events, template_train, CONFIG)
        secondo = enumerazione.punteggi_finestra(
            list(reversed(events)), template_train, CONFIG
        )
        self.assertEqual(primo, secondo)
        self.assertEqual(len(primo), 2)
        self.assertEqual(
            sorted(primo),
            [
                (BASE + timedelta(seconds=60), "10.0.0.1"),
                (BASE + timedelta(seconds=60), "10.0.0.2"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
