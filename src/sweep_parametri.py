#!/usr/bin/env python3
"""Sweep di un parametro alla volta su dataset fissi, con CSV e grafici."""
from __future__ import annotations

import csv
from pathlib import Path
from types import ModuleType
from typing import Any

from src import (
    dataset,
    tentativo0_soglia,
    tentativo_a_caratteri,
    tentativo_b_iforest,
    tentativo_c_sequenze,
)
from src.valutazione.compatibilita import valuta

RigaSweep = tuple[str, str, float, float]

# Una coppia per parametro; WINDOW_SIZE_SEC è variato sia per B sia per C.
COPPIE_SWEEP: tuple[tuple[ModuleType, str], ...] = (
    (tentativo0_soglia, "T0_MAD_K"),
    (tentativo_a_caratteri, "TA_SMOOTHING_ALPHA"),
    (tentativo_b_iforest, "TB_VAL_PERCENTILE"),
    (tentativo_c_sequenze, "TC_VAL_PERCENTILE"),
    (tentativo_b_iforest, "WINDOW_SIZE_SEC"),
    (tentativo_c_sequenze, "WINDOW_SIZE_SEC"),
)


def parse_griglia(raw: str) -> list[str]:
    """Divide la griglia CSV di config.env in valori testo, senza riconvertirli."""
    valori = [valore.strip() for valore in raw.split(",") if valore.strip()]
    if not valori:
        raise ValueError(f"griglia sweep vuota: {raw!r}")
    # I valori restano stringhe: la copia di config li passa ai rilevatori come
    # farebbe load_config, e il CSV mostra esattamente ciò che è stato provato.
    return valori


def scrivi_csv(percorso: Path, righe: list[RigaSweep]) -> None:
    """Scrive il CSV del parametro con una riga per valore provato."""
    with percorso.open("w", encoding="utf-8", newline="") as handle:
        scrittore = csv.writer(handle)
        scrittore.writerow(
            ("parametro", "valore", "falsi_allarmi_ora", "recall_episodio")
        )
        scrittore.writerows(righe)


def disegna_grafico(
    percorso: Path, parametro: str, righe: list[RigaSweep]
) -> None:
    """Disegna FA/ora e recall in due pannelli; Agg importato lazy per i test locali."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    valori = [riga[1] for riga in righe]
    falsi = [riga[2] for riga in righe]
    recall = [riga[3] for riga in righe]
    figure, assi = plt.subplots(1, 2, figsize=(10, 4))
    assi[0].plot(valori, falsi, marker="o")
    assi[0].set_xlabel(parametro)
    assi[0].set_ylabel("falsi allarmi/ora")
    assi[0].grid(True, alpha=0.3)
    assi[1].plot(valori, recall, marker="o")
    assi[1].set_xlabel(parametro)
    assi[1].set_ylabel("recall per episodio")
    assi[1].set_ylim(0, 1)
    assi[1].grid(True, alpha=0.3)
    figure.tight_layout()
    figure.savefig(percorso)
    plt.close(figure)


def esegui_sweep(
    config: dict[str, str],
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]],
    root: Path,
    coppie: tuple[tuple[ModuleType, str], ...] = COPPIE_SWEEP,
) -> None:
    """Riusa gli stessi train/val/test per ogni valore e scrive CSV e PNG in RESULTS_DIR."""
    destinazione = root / config["RESULTS_DIR"]
    destinazione.mkdir(parents=True, exist_ok=True)
    for modulo, chiave in coppie:
        righe: list[RigaSweep] = []
        for valore in parse_griglia(config[f"SWEEP_{chiave}"]):
            # Copia shallow: cambia solo il parametro sotto sweep, tutto il resto
            # (seed, percorsi, dataset) resta identico per ogni confronto.
            configurazione = dict(config)
            configurazione[chiave] = valore
            allarmi = modulo.rileva(train, val, test, configurazione)
            metriche = valuta(allarmi, configurazione, root)
            righe.append(
                (
                    chiave,
                    valore,
                    metriche["falsi_allarmi_ora"],
                    metriche["recall_episodio"],
                )
            )
        nome = f"sweep_{modulo.__name__.rsplit('.', 1)[-1]}_{chiave}"
        scrivi_csv(destinazione / f"{nome}.csv", righe)
        disegna_grafico(destinazione / f"{nome}.png", chiave, righe)


def main() -> None:
    """Carica una sola volta train/val/test ed esegue tutte le coppie di sweep."""
    base = Path(__file__).resolve().parent.parent
    config = dataset.load_config(base / "config.env")
    train = dataset.load_events("train", base).events
    val = dataset.load_events("val", base).events
    test = dataset.load_events("test", base).events
    esegui_sweep(config, train, val, test, base)


if __name__ == "__main__":
    main()
