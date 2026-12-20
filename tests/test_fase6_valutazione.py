#!/usr/bin/env python3
"""Controlli mirati sulla Fase 6: ritardo, D22, tabelle e determinismo."""
from __future__ import annotations

import csv
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from src import valutazione
from src.dataset import parse_duration
from src.rilevatori_comuni import Allarme

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOMI = (
    "tentativo0_soglia",
    "tentativo_a_caratteri",
    "tentativo_b_iforest",
    "tentativo_c_sequenze",
)

CONFIG_TEST: dict[str, str] = {
    "ATTACK_LOG_FILE": "registro_attacchi.csv",
    "ATTACKER_IP_PREFIX": "10.55.2",
    "DATA_DIR": "data",
    "MAX_BODY_LOG_BYTES": "131072",
    "MAX_FA_PER_HOUR": "1.0",
    "MAX_URL_DECODE_PASSES": "2",
    "RESULTS_DIR": "results",
    "SCORE_DECIMAL_PLACES": "4",
    "TA_SMOOTHING_ALPHA": "1e-3",
    "TA_VAL_PERCENTILE": "99.5",
    "TB_CONTAMINATION": "auto",
    "TB_N_ESTIMATORS": "200",
    "TB_N_JOBS": "1",
    "TB_VAL_PERCENTILE": "99.5",
    "TC_VAL_PERCENTILE": "99.5",
    "TEST_LOG_FILE": "test_nginx.log",
    "TRAIN_LOG_FILE": "train_nginx.log",
    "VAL_LOG_FILE": "val_nginx.log",
    "WARMUP_DURATION_DEV": "2m",
    "WINDOW_SIZE_SEC": "60",
}

EPISODI: list[dict[str, str]] = [
    {
        "inizio_utc": "2026-01-01T00:01:40Z",  # 100 s
        "fine_utc": "2026-01-01T00:03:20Z",  # 200 s
        "ip_attaccante": "10.55.2.10",
        "categoria_owasp": "A01:Injection",
    },
    {
        "inizio_utc": "2026-01-01T00:05:00Z",  # 300 s
        "fine_utc": "2026-01-01T00:06:40Z",  # 400 s
        "ip_attaccante": "10.55.2.11",
        "categoria_owasp": "A03:Access",
    },
    {
        "inizio_utc": "2026-01-01T00:08:20Z",  # 500 s
        "fine_utc": "2026-01-01T00:10:00Z",  # 600 s
        "ip_attaccante": "10.55.2.12",
        "categoria_owasp": "A01:Injection",
    },
]


def scrivi_contesto(root: Path) -> None:
    """Crea config, manifest, log vuoti e registro sintetici sotto una root temporanea."""
    (root / "config.env").write_text(
        "\n".join(f"{chiave}={valore}" for chiave, valore in CONFIG_TEST.items()) + "\n",
        encoding="utf-8",
    )
    results = root / "results"
    results.mkdir(exist_ok=True)
    for run in ("train", "val", "test"):
        (results / f"run_{run}.json").write_text(
            json.dumps(
                {
                    "start_run_utc": "2026-01-01T00:00:00Z",
                    "end_run_utc": "2026-01-01T01:00:00Z",
                    "profile": "dev",
                }
            ),
            encoding="utf-8",
        )
    dati = root / "data"
    dati.mkdir(exist_ok=True)
    for chiave in ("TRAIN_LOG_FILE", "VAL_LOG_FILE", "TEST_LOG_FILE"):
        (dati / CONFIG_TEST[chiave]).write_text("", encoding="utf-8")
    with (dati / CONFIG_TEST["ATTACK_LOG_FILE"]).open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        scrittore = csv.DictWriter(
            handle,
            fieldnames=["inizio_utc", "fine_utc", "ip_attaccante", "categoria_owasp"],
        )
        scrittore.writeheader()
        scrittore.writerows(EPISODI)


def allarme(
    secondi: int,
    ip: str,
    *,
    finestra_start: datetime | None = None,
    finestra_end: datetime | None = None,
) -> Allarme:
    """Allarme sintetico nello stesso formato dei rilevatori reali."""
    return Allarme(
        tentativo="test",
        granularita="finestra" if finestra_start is not None else "richiesta",
        timestamp_utc=BASE + timedelta(seconds=secondi),
        ip=ip,
        request_id=f"r-{secondi}",
        score=1.0,
        features={},
        valori_normali={},
        finestra_start=finestra_start,
        finestra_end=finestra_end,
    )


class _ModuloFinto:
    """Stub di un tentativo: restituisce allarmi fissi senza sklearn."""

    def __init__(self, allarmi: list[Allarme]) -> None:
        self._allarmi = allarmi

    def rileva(
        self,
        train: list[dict[str, Any]],
        val: list[dict[str, Any]],
        test: list[dict[str, Any]],
        config: dict[str, str],
    ) -> list[Allarme]:
        return list(self._allarmi)


def celle(riga: str) -> list[str]:
    """Splitta una riga Markdown nelle sue celle, senza dipendere da parser esterni."""
    return [cella.strip() for cella in riga.strip().strip("|").split("|")]


class TestFase6Valutazione(unittest.TestCase):
    def test_ritardo_caso_noto(self) -> None:
        # Episodio 1: due allarmi, vale il primo (140 s → 40 s di ritardo).
        # Episodio 2: finestra [300, 360) con timestamp = w_end = 360 (D22) → 60 s.
        # Episodio 3: nessun allarme, quindi escluso dalla media.
        allarmi = [
            allarme(180, "10.55.2.50"),
            allarme(140, "10.55.2.10"),
            allarme(
                360,
                "10.55.2.11",
                finestra_start=BASE + timedelta(seconds=300),
                finestra_end=BASE + timedelta(seconds=360),
            ),
        ]
        self.assertEqual(valutazione.ritardo_medio(allarmi, EPISODI, CONFIG_TEST), 50.0)
        self.assertEqual(valutazione.ritardo_medio([], EPISODI, CONFIG_TEST), 0.0)

    def test_spiegabilita(self) -> None:
        attesi = {
            "tentativo0_soglia": (True, "soglia MAD sulla lunghezza URI"),
            "tentativo_a_caratteri": (True, "contributo dei caratteri per parametro"),
            "tentativo_b_iforest": (
                False,
                "score di Isolation Forest senza contributo per feature",
            ),
            "tentativo_c_sequenze": (
                True,
                "conteggio endpoint interni e path mai visti",
            ),
        }
        for nome, atteso in attesi.items():
            self.assertEqual(valutazione.spiegabilita(nome), atteso)
            self.assertFalse(any(carattere.isdigit() for carattere in atteso[1]))
        with self.assertRaisesRegex(ValueError, "tentativo sconosciuto"):
            valutazione.spiegabilita("inesistente")

    def test_matrice_owasp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            allarmi = {
                "tentativo0_soglia": [
                    allarme(140, "10.55.2.10"),
                    allarme(350, "10.55.2.11"),
                ],
                "tentativo_c_sequenze": [allarme(350, "10.55.2.11")],
            }
            percorso = valutazione.scrivi_tabella_confronto(
                allarmi, EPISODI, CONFIG_TEST, root
            )
            righe = percorso.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                celle(righe[0]),
                ["categoria_owasp", "tentativo0_soglia", "tentativo_c_sequenze"],
            )
            self.assertEqual(celle(righe[2]), ["A01:Injection", "1/2", "0/2"])
            self.assertEqual(celle(righe[3]), ["A03:Access", "1/1", "1/1"])
            self.assertEqual(celle(righe[4]), ["totali", "2/3", "1/3"])

    def test_tabella_valutazione_e_d22(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            casi = {
                "tentativo0_soglia": [allarme(140, "10.55.2.10")],
                "tentativo_a_caratteri": [
                    allarme(140, "10.55.2.10"),
                    allarme(350, "10.55.2.11"),
                ],
                "tentativo_b_iforest": [
                    allarme(350, "10.55.2.11"),
                    allarme(550, "10.55.2.12"),
                ],
                "tentativo_c_sequenze": [
                    allarme(140, "10.55.2.10"),
                    allarme(350, "10.55.2.11"),
                    allarme(550, "10.55.2.12"),
                ],
            }
            risultati: dict[str, dict[str, Any]] = {}
            for nome, allarmi in casi.items():
                spiegabile, motivo = valutazione.spiegabilita(nome)
                metriche = valutazione.valuta(
                    allarmi, CONFIG_TEST, root, spiegabile=spiegabile
                )
                self.assertIn("ritardo", metriche)
                self.assertIn("spiegabilita", metriche)
                self.assertTrue(metriche["entro_budget"])  # nessun falso allarme
                risultati[nome] = {
                    "falsi_allarmi_ora": round(
                        float(metriche["falsi_allarmi_ora"]), 4
                    ),
                    "recall_episodio": round(float(metriche["recall_episodio"]), 4),
                    "ritardo": round(float(metriche["ritardo"]), 4),
                    "spiegabilita": bool(metriche["spiegabilita"]),
                    "entro_budget": bool(metriche["entro_budget"]),
                    "costo_calcolo_sec": 0.0,
                    "motivo": motivo,
                }

            self.assertEqual(
                valutazione.scegli_vincitore(risultati, CONFIG_TEST),
                "tentativo_c_sequenze",
            )
            # Spareggio: a parità di recall vince il ritardo minore, poi la spiegabilità.
            pareggio = {
                nome: dict(risultati[nome], recall_episodio=1.0) for nome in NOMI
            }
            pareggio["tentativo0_soglia"]["ritardo"] = 10.0
            pareggio["tentativo_a_caratteri"]["ritardo"] = 20.0
            self.assertEqual(
                valutazione.scegli_vincitore(pareggio, CONFIG_TEST),
                "tentativo0_soglia",
            )
            pareggio["tentativo0_soglia"]["ritardo"] = 20.0
            # A parità di ritardo, il tentativo spiegabile batte B (non spiegabile).
            pareggio["tentativo_b_iforest"]["ritardo"] = 20.0
            self.assertEqual(
                valutazione.scegli_vincitore(pareggio, CONFIG_TEST),
                "tentativo0_soglia",
            )

            percorso = valutazione.scrivi_tabella_valutazione(
                risultati, CONFIG_TEST, root
            )
            righe = percorso.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                celle(righe[0]),
                [
                    "tentativo",
                    "falsi_allarmi_ora",
                    "recall_episodio",
                    "ritardo_medio_sec",
                    "costo_calcolo_sec",
                    "spiegabile",
                    "motivo",
                    "entro_budget",
                    "vincitore",
                ],
            )
            vincitori = [celle(riga)[-1] for riga in righe[2:]]
            self.assertEqual(vincitori.count("sì"), 1)
            riga_vincitore = celle(
                next(riga for riga in righe[2:] if celle(riga)[0] == "tentativo_c_sequenze")
            )
            self.assertEqual(riga_vincitore[2], "1.0")  # recall calcolato
            self.assertEqual(riga_vincitore[3], "46.6667")  # media di 40, 50, 50
            self.assertEqual(riga_vincitore[5], "sì")
            self.assertEqual(riga_vincitore[7], "sì")
            self.assertEqual(riga_vincitore[8], "sì")

    def test_determinismo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            liste = {
                "tentativo0_soglia": [allarme(140, "10.55.2.10")],
                "tentativo_a_caratteri": [allarme(350, "10.55.2.11")],
                "tentativo_b_iforest": [allarme(550, "10.55.2.12")],
                "tentativo_c_sequenze": [
                    allarme(140, "10.55.2.10"),
                    allarme(550, "10.55.2.12"),
                ],
            }
            moduli = tuple(
                (nome, _ModuloFinto(liste[nome])) for nome, _ in valutazione._MODULI
            )
            with patch.object(valutazione, "_MODULI", moduli):
                primo = valutazione.esegui_valutazione(CONFIG_TEST, root)
                secondo = valutazione.esegui_valutazione(CONFIG_TEST, root)
            self.assertEqual(set(primo), set(NOMI))
            for nome in NOMI:
                a = {k: v for k, v in primo[nome].items() if k != "costo_calcolo_sec"}
                b = {k: v for k, v in secondo[nome].items() if k != "costo_calcolo_sec"}
                self.assertEqual(a, b, nome)
            # Durata del traffico normale: 1 h meno 2 m di warmup.
            self.assertAlmostEqual(
                (3600 - parse_duration(CONFIG_TEST["WARMUP_DURATION_DEV"])) / 3600,
                58 / 60,
            )


if __name__ == "__main__":
    unittest.main()
