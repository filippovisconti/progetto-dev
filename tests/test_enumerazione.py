"""Controlli P1 sul componente di enumerazione: template, valori distinti, guardia."""
from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from src.esperimento.formattazione import formatta_metrica
from src.esperimento.rilevatori import enumerazione
from src.esperimento.rilevatori.comuni import Allarme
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
    query_pairs: list[tuple[str, str]] | None = None,
) -> dict[str, object]:
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondi),
        "ip": ip,
        "path": path,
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

    def test_un_solo_id_e_401_non_allarmano(self) -> None:
        train = [evento(0, "/rest/basket/1")]
        template_train = enumerazione.impara_template(train)
        val = [evento(0, "/rest/basket/7", status=401)]
        test = [
            evento(0, "/rest/basket/8", status=401),
            evento(1, "/rest/basket/8", status=401),
            evento(2, "/rest/basket/8", status=401),
        ]
        val_score = next(
            iter(enumerazione.punteggi_finestra(val, template_train, CONFIG).values())
        )["punteggio"]
        test_score = next(
            iter(enumerazione.punteggi_finestra(test, template_train, CONFIG).values())
        )["punteggio"]
        self.assertEqual(val_score, 1.0)
        self.assertEqual(test_score, 1.0)
        contesto = ContestoRun(
            run="val", eventi=[], manifest={}, ore=1.0, episodi=[], richieste=[]
        )
        punto = scegli_punto_operativo(
            [allarme_enumerazione(val_score)], contesto, CONFIG
        )
        filtrati = filtra_candidati(
            [allarme_enumerazione(test_score)], punto["soglie"]
        )
        self.assertEqual(filtrati, [])

    def test_stato_401_non_cambia_punteggio(self) -> None:
        train = [evento(0, "/api/Users")]
        template_train = enumerazione.impara_template(train)
        senza_401 = [evento(0, "/api/Products"), evento(1, "/api/Products/1")]
        con_401 = [
            evento(0, "/api/Products", status=401),
            evento(1, "/api/Products/1", status=401),
        ]
        self.assertEqual(
            enumerazione.punteggi_finestra(senza_401, template_train, CONFIG),
            enumerazione.punteggi_finestra(con_401, template_train, CONFIG),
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
