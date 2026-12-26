#!/usr/bin/env python3
"""Sweep di un parametro alla volta su dataset fissi, con CSV e grafici."""
from __future__ import annotations

import csv
from pathlib import Path
from types import ModuleType
from typing import Any

from src.esperimento import dataset
from src.esperimento.rilevatori import (
    rilevatore_01_base,
    rilevatore_02_char_distribution,
)
from src.esperimento.valutazione.compatibilita import valuta

RigaSweep = tuple[str, str, float, float]

# Una coppia per parametro dei rilevatori attivi.
COPPIE_SWEEP: tuple[tuple[ModuleType, str], ...] = (
    (rilevatore_01_base, "BASE_MAD_K"),
    (rilevatore_02_char_distribution, "CHAR_DISTRIBUTION_SMOOTHING_ALPHA"),
)


def parse_griglia(raw: str) -> list[str]:
    """Divide la griglia CSV di config/config.env in valori testo, senza riconvertirli."""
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


def _eventi_test_per_run(
    test: list[dict[str, Any]] | dict[str, list[dict[str, Any]]],
    config: dict[str, str],
) -> dict[str, list[dict[str, Any]]]:
    """Accetta mappa run->eventi; una lista resta valida con una sola run in RUNS_TEST."""
    if isinstance(test, dict):
        if not test:
            raise ValueError("esegui_sweep: nessuna run di test")
        return test
    runs = dataset.lista_run(config, "RUNS_TEST")
    if len(runs) != 1:
        raise ValueError(
            "esegui_sweep: con più run in RUNS_TEST serve la mappa run->eventi"
        )
    return {runs[0]: test}


def esegui_sweep(
    config: dict[str, str],
    train: list[dict[str, Any]],
    val: list[dict[str, Any]],
    test: list[dict[str, Any]] | dict[str, list[dict[str, Any]]],
    root: Path,
    coppie: tuple[tuple[ModuleType, str], ...] = COPPIE_SWEEP,
) -> None:
    """Riusa gli stessi train/val/test per ogni valore e scrive CSV e PNG in RESULTS_DIR."""
    test_per_run = _eventi_test_per_run(test, config)
    destinazione = root / config["RESULTS_DIR"]
    destinazione.mkdir(parents=True, exist_ok=True)
    for modulo, chiave in coppie:
        righe: list[RigaSweep] = []
        for valore in parse_griglia(config[f"SWEEP_{chiave}"]):
            # Copia shallow: cambia solo il parametro sotto sweep, tutto il resto
            # (seed, percorsi, dataset) resta identico per ogni confronto.
            configurazione = dict(config)
            configurazione[chiave] = valore
            falsi = 0
            ore = 0.0
            rilevati = 0
            episodi = 0
            for run, eventi_test in test_per_run.items():
                allarmi = modulo.rileva(train, val, eventi_test, configurazione)
                metriche = valuta(
                    allarmi, configurazione, root, run=run, dettagli=True
                )
                falsi += int(metriche["falsi_allarmi"])
                ore += float(metriche["ore_normali"])
                rilevati += int(metriche["episodi_rilevati"])
                episodi += int(metriche["episodi_totali"])
            # Metriche polate: i falsi allarmi si sommano sulle ore normali e gli
            # episodi rilevati sul totale, come nelle metriche di confronto.
            righe.append((chiave, valore, falsi / ore, rilevati / episodi))
        nome = f"sweep_{modulo.__name__.rsplit('.', 1)[-1]}_{chiave}"
        scrivi_csv(destinazione / f"{nome}.csv", righe)
        disegna_grafico(destinazione / f"{nome}.png", chiave, righe)


def main() -> None:
    """Carica una sola volta train/val/test ed esegue tutte le coppie di sweep."""
    base = Path(__file__).resolve().parents[2]
    config = dataset.load_config(base / "config" / "config.env")
    train = dataset.load_events("train", base).events
    val = dataset.load_events("val", base).events
    test_per_run = {
        run: dataset.load_events(run, base).events
        for run in dataset.lista_run(config, "RUNS_TEST")
    }
    esegui_sweep(config, train, val, test_per_run, base)


if __name__ == "__main__":
    main()
