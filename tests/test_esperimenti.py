#!/usr/bin/env python3
"""Controlli mirati su C-flusso e sull'harness di confronto delle strategie."""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from esperimenti import c_flusso, valuta_strategie
from src import valutazione
from src.rilevatori_comuni import Allarme

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)

CONFIG_TEST: dict[str, str] = {
    "ATTACK_LOG_FILE": "registro_attacchi.csv",
    "ATTACKER_IP_PREFIX": "10.55.2",
    "DATA_DIR": "data",
    "MAX_BODY_LOG_BYTES": "131072",
    "MAX_FA_PER_HOUR": "1.0",
    "MAX_URL_DECODE_PASSES": "2",
    "RESULTS_DIR": "results",
    "SCORE_DECIMAL_PLACES": "4",
    "T0_MAD_K": "5.0",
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
        "inizio_utc": "2026-01-01T00:01:40Z",
        "fine_utc": "2026-01-01T00:03:20Z",
        "ip_attaccante": "10.55.2.10",
        "categoria_owasp": "A01:Injection",
    }
]


def evento(secondi: int, ip: str, path: str) -> dict[str, Any]:
    """Evento sintetico in memoria con i soli campi usati dal windowing."""
    return {
        "timestamp_utc": BASE + timedelta(seconds=secondi),
        "request_id": f"r-{secondi:03d}-{ip}-{path}",
        "ip": ip,
        "path": path,
    }


def scrivi_contesto(root: Path) -> None:
    """Config, manifest, log vuoti e registro sintetici sotto una root temporanea."""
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


def allarme(secondi: int, ip: str) -> Allarme:
    """Allarme sintetico su richiesta, dentro il primo episodio."""
    return Allarme(
        tentativo="test",
        granularita="richiesta",
        timestamp_utc=BASE + timedelta(seconds=secondi),
        ip=ip,
        request_id=f"r-{secondi}",
        score=1.0,
        features={},
        valori_normali={},
    )


class _RilevatoreFinto:
    """Stub: restituisce allarmi fissi senza avviare modelli reali."""

    def __init__(self, allarmi: list[Allarme]) -> None:
        self._allarmi = allarmi

    def rileva(self, train: Any, val: Any, test: Any, config: Any) -> list[Allarme]:
        return list(self._allarmi)


def moduli_finti() -> tuple[tuple[str, Any, bool], ...]:
    """Sostituisce i rilevatori reali con stub deterministici per l'harness."""
    liste: dict[str, list[Allarme]] = {
        nome: [] for nome, _, _ in valuta_strategie._RILEVATORI
    }
    liste["tentativo_c_sequenze"] = [allarme(140, "10.55.2.10")]
    return tuple(
        (nome, _RilevatoreFinto(liste[nome]), spiegabile)
        for nome, _, spiegabile in valuta_strategie._RILEVATORI
    )


def celle(riga: str) -> list[str]:
    """Splitta una riga Markdown nelle sue celle."""
    return [cella.strip() for cella in riga.strip().strip("|").split("|")]


class TestCFlusso(unittest.TestCase):
    def test_novita_path_non_contata(self) -> None:
        # Due finestre con path diversi ma stesso numero di richieste devono
        # avere lo stesso score: il path nuovo non è una feature.
        ingressi = ["/login"]
        noti = [evento(i, "10.55.1.10", path) for i, path in enumerate(("/a", "/b", "/c"))]
        nuovi = [evento(i, "10.55.1.10", path) for i, path in enumerate(("/x", "/y", "/z"))]
        self.assertEqual(c_flusso.conta_senza_ingresso(noti, ingressi), 3)
        self.assertEqual(c_flusso.conta_senza_ingresso(nuovi, ingressi), 3)
        primo = c_flusso.score_finestra(noti, ingressi, 3.0, 0.0, CONFIG_TEST)
        secondo = c_flusso.score_finestra(nuovi, ingressi, 3.0, 0.0, CONFIG_TEST)
        self.assertEqual(primo, secondo)
        self.assertEqual(set(primo), {"senza_ingresso", "tasso_deviante", "score"})
        # Con l'ingresso presente nella finestra il conteggio è zero, qualunque path.
        con_ingresso = noti + [evento(4, "10.55.1.10", "/login")]
        self.assertEqual(c_flusso.conta_senza_ingresso(con_ingresso, ingressi), 0)

    def test_tasso_deviante_caso_noto(self) -> None:
        self.assertEqual(c_flusso.tasso_deviante(11, 5.0, 2.0, CONFIG_TEST), 3.0)
        # MAD zero: floor 1/K con K=5, quindi uno scarto di 1 vale 5.
        self.assertEqual(c_flusso.tasso_deviante(6, 5.0, 0.0, CONFIG_TEST), 5.0)
        # Scarto negativo diventa positivo (distanza dalla mediana).
        self.assertEqual(c_flusso.tasso_deviante(1, 5.0, 2.0, CONFIG_TEST), 2.0)

    def test_calibrazione_solo_su_val(self) -> None:
        train: list[dict[str, Any]] = []
        for w in range(5):
            for j, path in enumerate(("/login", "/a", "/b")):
                train.append(evento(w * 60 + j, "10.55.1.10", path))
        test = [evento(j, "10.55.2.10", "/b") for j in range(10)]

        val = [evento(j, "10.55.1.11", path) for j, path in enumerate(("/login", "/a", "/b"))]
        allarmi = c_flusso.rileva(train, val, test, CONFIG_TEST)
        self.assertEqual(len(allarmi), 1)
        allarme = allarmi[0]
        self.assertEqual(allarme.tentativo, "C-flusso")
        self.assertEqual(allarme.granularita, "finestra")
        self.assertEqual(allarme.features, {"senza_ingresso": 10, "tasso_deviante": 35.0})
        self.assertEqual(allarme.score, 45.0)
        self.assertEqual(allarme.finestra_start, BASE)
        self.assertEqual(allarme.finestra_end, BASE + timedelta(seconds=60))
        self.assertEqual(allarme.valori_normali["soglia"], 0.0)  # percentile su val
        self.assertEqual(allarme.valori_normali["entry_endpoints"], ["/login"])

        # Alzando solo val la soglia sale e lo stesso test non allarma più.
        val_alto = [evento(j, "10.55.1.11", "/b") for j in range(20)]
        self.assertEqual(c_flusso.rileva(train, val_alto, test, CONFIG_TEST), [])


class TestHarness(unittest.TestCase):
    def test_csv_md_e_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            with patch.object(valuta_strategie, "_RILEVATORI", moduli_finti()):
                risultati = valuta_strategie.esegui(CONFIG_TEST, root)
                csv_path = valuta_strategie.scrivi_csv(
                    risultati, CONFIG_TEST, root, "confronto"
                )
                md_path = valuta_strategie.scrivi_md(
                    risultati, CONFIG_TEST, root, "confronto"
                )
                output = StringIO()
                with (
                    patch.object(
                        sys,
                        "argv",
                        [
                            "valuta_strategie",
                            "--nome",
                            "cli",
                            "--root",
                            str(root),
                        ],
                    ),
                    redirect_stdout(output),
                ):
                    valuta_strategie.main()

            with csv_path.open(encoding="utf-8", newline="") as handle:
                righe_csv = list(csv.DictReader(handle))
            self.assertEqual(
                tuple(righe_csv[0]), valuta_strategie.COLONNE_CSV
            )
            self.assertEqual(
                len(righe_csv), len(valuta_strategie._RILEVATORI)
            )
            riga_c = next(
                riga
                for riga in righe_csv
                if riga["tentativo"] == "tentativo_c_sequenze"
            )
            self.assertEqual(float(riga_c["recall_episodio"]), 1.0)
            self.assertEqual(float(riga_c["recall_stretto"]), 1.0)

            righe_md = md_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(celle(righe_md[0]), list(valuta_strategie.COLONNE_MD))
            vincitori = [celle(riga)[-1] for riga in righe_md[2:]]
            self.assertEqual(vincitori.count("sì"), 1)
            vincitore = next(
                celle(riga)[0] for riga in righe_md[2:] if celle(riga)[-1] == "sì"
            )
            self.assertEqual(vincitore, "tentativo_c_sequenze")

            stampato = output.getvalue()
            self.assertIn(str(root / "results" / "esperimenti" / "cli.csv"), stampato)
            self.assertIn(str(root / "results" / "esperimenti" / "cli.md"), stampato)

    def test_recall_stretto_ip_esatto(self) -> None:
        # Stesso prefisso ma IP diverso: D22 lo accetta, lo stretto no.
        allarmi = [allarme(140, "10.55.2.99")]
        self.assertEqual(
            valutazione.recall_per_episodio(allarmi, EPISODI, CONFIG_TEST), 1.0
        )
        self.assertEqual(
            valutazione.recall_per_episodio(
                allarmi, EPISODI, CONFIG_TEST, ip_esatto=True
            ),
            0.0,
        )
        # Con IP esatto entrambi lo contano.
        esatti = [allarme(140, "10.55.2.10")]
        self.assertEqual(
            valutazione.recall_per_episodio(esatti, EPISODI, CONFIG_TEST), 1.0
        )
        self.assertEqual(
            valutazione.recall_per_episodio(
                esatti, EPISODI, CONFIG_TEST, ip_esatto=True
            ),
            1.0,
        )
        with self.assertRaises(ValueError):
            valutazione.recall_per_episodio(
                esatti, [], CONFIG_TEST, ip_esatto=True
            )

    def test_nome_obbligatorio(self) -> None:
        with patch.object(sys, "argv", ["valuta_strategie"]):
            with self.assertRaises(SystemExit):
                valuta_strategie.main()

    def test_determinismo_costo_escluso(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scrivi_contesto(root)
            with patch.object(valuta_strategie, "_RILEVATORI", moduli_finti()):
                primo = valuta_strategie.esegui(CONFIG_TEST, root)
                secondo = valuta_strategie.esegui(CONFIG_TEST, root)
            self.assertEqual(
                set(primo), {nome for nome, _, _ in valuta_strategie._RILEVATORI}
            )
            for nome in primo:
                a = {
                    chiave: valore
                    for chiave, valore in primo[nome].items()
                    if chiave != "costo_calcolo_sec"
                }
                b = {
                    chiave: valore
                    for chiave, valore in secondo[nome].items()
                    if chiave != "costo_calcolo_sec"
                }
                self.assertEqual(a, b, nome)


if __name__ == "__main__":
    unittest.main()
