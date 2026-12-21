#!/usr/bin/env python3
"""Harness di confronto: quattro tentativi baseline, sei varianti C e quattro fusioni B+C."""
from __future__ import annotations

import argparse
import csv
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from esperimenti import c_flusso, fusione, ordine
from src import (
    tentativo0_soglia,
    tentativo_a_caratteri,
    tentativo_b_iforest,
    tentativo_c_sequenze,
    valutazione,
)
from src.dataset import load_config, load_events
from src.rilevatori_comuni import arrotonda_score

# Colonne richieste dal confronto: il costo è tenero (varia tra host), per D22
# conta solo entro il budget; spiegabilità e ritardo servono allo spareggio.
COLONNE_CSV: tuple[str, ...] = (
    "tentativo",
    "falsi_allarmi_ora",
    "recall_episodio",
    # Diagnostica: match con IP esatto, senza il prefisso che gonfia D22.
    "recall_stretto",
    "ritardo_medio_sec",
    "costo_calcolo_sec",
    "entro_budget",
)
COLONNE_MD: tuple[str, ...] = COLONNE_CSV + ("vincitore",)

# Tuple ordinata: nessun set iterato, come in esegui_valutazione. I flag dei
# baseline vengono dalla stessa tabella usata da valutazione.py, non duplicati.
_RILEVATORI: tuple[tuple[str, Any, bool], ...] = (
    (
        "tentativo0_soglia",
        tentativo0_soglia,
        valutazione.spiegabilita("tentativo0_soglia")[0],
    ),
    (
        "tentativo_a_caratteri",
        tentativo_a_caratteri,
        valutazione.spiegabilita("tentativo_a_caratteri")[0],
    ),
    (
        "tentativo_b_iforest",
        tentativo_b_iforest,
        valutazione.spiegabilita("tentativo_b_iforest")[0],
    ),
    (
        "tentativo_c_sequenze",
        tentativo_c_sequenze,
        valutazione.spiegabilita("tentativo_c_sequenze")[0],
    ),
    # C-flusso è spiegabile per costruzione: due conteggi, nessun modello opaco.
    ("C-flusso", c_flusso, True),
    # C-ordine è spiegabile per costruzione: prereq violati e regressioni,
    # più il tasso di volume nella variante mista (sempre conteggi noti).
    ("C-ordine", ordine, True),
    # L'harness chiama `modulo.rileva`: la variante mista espone lo stesso
    # nome con la funzione che somma anche il tasso di volume.
    ("C-ordine+tasso", SimpleNamespace(rileva=ordine.rileva_con_tasso), True),
    # Normalizzazione per richieste: i conteggi assoluti penalizzavano le
    # sessioni lunghe, il tasso separa gli attacchi brevi ad alta deviazione.
    ("C-ordine-rate", SimpleNamespace(rileva=ordine.rileva_rate), True),
    (
        "C-ordine-rate+tasso",
        SimpleNamespace(rileva=ordine.rileva_rate_con_tasso),
        True,
    ),
    ("C-progressione", SimpleNamespace(rileva=ordine.rileva_progressione), True),
    # Fusioni B+C: score binario e B è un modello opaco, quindi la fusione non
    # è completamente spiegabile (nessun flag true arbitrario).
    ("BC-AND", SimpleNamespace(rileva=fusione.rileva_bc_and), False),
    ("BC-OR", SimpleNamespace(rileva=fusione.rileva_bc_or), False),
    ("BC-prog-AND", SimpleNamespace(rileva=fusione.rileva_bc_prog_and), False),
    ("BC-prog-OR", SimpleNamespace(rileva=fusione.rileva_bc_prog_or), False),
)


def esegui(
    config: dict[str, str], root: Path
) -> dict[str, dict[str, Any]]:
    """Carica train/val/test una sola volta e calcola le metriche dei 14 rilevatori."""
    train = load_events("train", root).events
    val = load_events("val", root).events
    test = load_events("test", root).events
    episodi = valutazione.carica_registro(root)

    risultati: dict[str, dict[str, Any]] = {}
    for nome, modulo, spiegabile in _RILEVATORI:
        inizio = time.perf_counter()
        allarmi = modulo.rileva(train, val, test, config)
        costo = time.perf_counter() - inizio
        metriche = valutazione.valuta(
            allarmi,
            config,
            root,
            ritardo=valutazione.ritardo_medio(allarmi, episodi, config),
            spiegabile=spiegabile,
        )
        ritardo = arrotonda_score(float(metriche["ritardo"]), config)
        risultati[nome] = {
            "tentativo": nome,
            "falsi_allarmi_ora": arrotonda_score(
                float(metriche["falsi_allarmi_ora"]), config
            ),
            "recall_episodio": arrotonda_score(
                float(metriche["recall_episodio"]), config
            ),
            "recall_stretto": arrotonda_score(
                float(
                    valutazione.recall_per_episodio(
                        allarmi, episodi, config, ip_esatto=True
                    )
                ),
                config,
            ),
            "ritardo_medio_sec": ritardo,
            "costo_calcolo_sec": arrotonda_score(costo, config),
            "entro_budget": bool(metriche["entro_budget"]),
            # Chiavi attese dallo spareggio D22 di scegli_vincitore.
            "ritardo": ritardo,
            "spiegabilita": bool(metriche["spiegabilita"]),
        }
    return risultati


def scrivi_csv(
    risultati: dict[str, dict[str, Any]],
    config: dict[str, str],
    root: Path,
    nome: str,
) -> Path:
    """Scrive le metriche in results/esperimenti/<nome>.csv con LF."""
    cartella = root / config["RESULTS_DIR"] / "esperimenti"
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / f"{nome}.csv"
    with percorso.open("w", encoding="utf-8", newline="") as handle:
        scrittore = csv.DictWriter(
            handle, fieldnames=COLONNE_CSV, lineterminator="\n"
        )
        scrittore.writeheader()
        for chiave in sorted(risultati):
            riga = risultati[chiave]
            scrittore.writerow(
                {colonna: riga[colonna] for colonna in COLONNE_CSV}
            )
    return percorso


def scrivi_md(
    risultati: dict[str, dict[str, Any]],
    config: dict[str, str],
    root: Path,
    nome: str,
) -> Path:
    """Scrive la tabella di confronto e segna il vincitore D22 in <nome>.md."""
    cartella = root / config["RESULTS_DIR"] / "esperimenti"
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / f"{nome}.md"
    vincitore = valutazione.scegli_vincitore(risultati, config)
    righe = [
        "| " + " | ".join(COLONNE_MD) + " |",
        "| " + " | ".join("---" for _ in COLONNE_MD) + " |",
    ]
    for chiave in sorted(risultati):
        riga = risultati[chiave]
        celle = [str(riga[colonna]) for colonna in COLONNE_CSV]
        celle.append("sì" if chiave == vincitore else "—")
        righe.append("| " + " | ".join(celle) + " |")
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def main() -> None:
    """CLI: python3 -m esperimenti.valuta_strategie --nome <nome> [--root <root>]."""
    parser = argparse.ArgumentParser(
        description="Confronta le strategie di rilevamento e scrive CSV e MD."
    )
    parser.add_argument("--nome", required=True, help="nome dei file di output")
    parser.add_argument(
        "--root", type=Path, default=None, help="root alternativa del progetto"
    )
    args = parser.parse_args()
    base = (
        args.root
        if args.root is not None
        else Path(__file__).resolve().parent.parent
    )
    config = load_config(base / "config.env")
    risultati = esegui(config, base)
    print(scrivi_csv(risultati, config, base, args.nome))
    print(scrivi_md(risultati, config, base, args.nome))


if __name__ == "__main__":
    main()
