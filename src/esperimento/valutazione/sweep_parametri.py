#!/usr/bin/env python3
"""Sweep di un parametro alla volta su dataset fissi, con CSV, PDF vettoriale e tabella."""
from __future__ import annotations

import csv
from pathlib import Path
from types import ModuleType
from typing import Any, NamedTuple

from src.esperimento import dataset
from src.esperimento.formattazione import formatta_metrica
from src.esperimento.rilevatori import (
    rilevatore_01_base,
    rilevatore_02_char_distribution,
    rilevatore_03_hybrid,
    rilevatore_04_isolation_forest,
)
from src.esperimento.valutazione.caricamento import carica_contesto
from src.esperimento.valutazione.dati import ContestoRun
from src.esperimento.valutazione.esecuzione import (
    allarmi_per_contesti,
    prepara_rilevatore,
    prepara_train_cal,
)
from src.esperimento.valutazione.metriche import (
    aggrega_run,
    metriche_per_tipo,
    valuta_run,
)


class RigaSweep(NamedTuple):
    """Riga del CSV: metriche polate sulle run di test per un valore del parametro."""

    parametro: str
    valore: str
    falsi_allarmi_ora: float
    falsi_incidenti_ora: float
    recall_episodio: float
    recall_facile: float | None
    recall_media: float | None
    recall_difficile: float | None


# Coppie storico iperparametro + punto operativo di calibrazione.
COPPIE_SWEEP: tuple[tuple[ModuleType, str], ...] = (
    (rilevatore_01_base, "BASE_MAD_K"),
    (rilevatore_02_char_distribution, "CHAR_DISTRIBUTION_SMOOTHING_ALPHA"),
    # Punto operativo di calibrazione: ricalibratura su cal per ogni budget.
    (rilevatore_02_char_distribution, "MAX_FALSE_INCIDENTS_PER_HOUR"),
    (rilevatore_03_hybrid, "MAX_FALSE_INCIDENTS_PER_HOUR"),
    (rilevatore_04_isolation_forest, "MAX_FALSE_INCIDENTS_PER_HOUR"),
)

_COLONNE_CSV = (
    "parametro",
    "valore",
    "falsi_allarmi_ora",
    "falsi_incidenti_ora",
    "recall_episodio",
    "recall_facile",
    "recall_media",
    "recall_difficile",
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
        scrittore.writerow(_COLONNE_CSV)
        scrittore.writerows(righe)


def disegna_grafico(
    percorso: Path, parametro: str, righe: list[RigaSweep]
) -> None:
    """Disegna FA/ora, falsi incidenti/ora e recall in PDF vettoriale (Agg lazy)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    valori = [riga.valore for riga in righe]
    figure, assi = plt.subplots(1, 3, figsize=(15, 4))
    assi[0].plot(valori, [riga.falsi_allarmi_ora for riga in righe], marker="o")
    assi[0].set_xlabel(parametro)
    assi[0].set_ylabel("falsi allarmi/ora")
    assi[0].grid(True, alpha=0.3)
    assi[1].plot(valori, [riga.falsi_incidenti_ora for riga in righe], marker="o")
    assi[1].set_xlabel(parametro)
    assi[1].set_ylabel("falsi incidenti/ora")
    assi[1].grid(True, alpha=0.3)
    assi[2].plot(
        valori, [riga.recall_episodio for riga in righe], marker="o", label="complessivo"
    )
    for campo, etichetta in (
        ("recall_facile", "facile"),
        ("recall_media", "media"),
        ("recall_difficile", "difficile"),
    ):
        punti = [
            (riga.valore, getattr(riga, campo))
            for riga in righe
            if getattr(riga, campo) is not None
        ]
        if punti:
            assi[2].plot(
                [punto[0] for punto in punti],
                [punto[1] for punto in punti],
                marker=".",
                linestyle="--",
                label=etichetta,
            )
    assi[2].set_xlabel(parametro)
    assi[2].set_ylabel("recall per episodio")
    assi[2].set_ylim(0, 1)
    assi[2].grid(True, alpha=0.3)
    if any(
        getattr(riga, campo) is not None
        for riga in righe
        for campo in ("recall_facile", "recall_media", "recall_difficile")
    ):
        assi[2].legend()
    figure.tight_layout()
    figure.savefig(percorso)
    plt.close(figure)


def scrivi_tabella_punti_operativi(
    percorso: Path, righe: list[tuple[str, RigaSweep]]
) -> None:
    """Tabella Markdown riepilogativa del trade-off sul budget di falsi incidenti."""
    intestazioni = [
        "rilevatore",
        "obiettivo falsi incidenti/ora",
        "falsi incidenti/ora",
        "falsi allarmi/ora",
        "recall episodio",
        "recall facile",
        "recall media",
        "recall difficile",
    ]
    uscita = [
        "| " + " | ".join(intestazioni) + " |",
        "| " + " | ".join("---" for _ in intestazioni) + " |",
    ]
    for nome, riga in righe:
        uscita.append(
            "| "
            + " | ".join(
                [
                    nome,
                    riga.valore,
                    formatta_metrica(riga.falsi_incidenti_ora),
                    formatta_metrica(riga.falsi_allarmi_ora),
                    formatta_metrica(riga.recall_episodio),
                    formatta_metrica(riga.recall_facile),
                    formatta_metrica(riga.recall_media),
                    formatta_metrica(riga.recall_difficile),
                ]
            )
            + " |"
        )
    percorso.write_text("\n".join(uscita) + "\n", encoding="utf-8")


def _contesti_test_per_run(
    test: ContestoRun | list[ContestoRun] | dict[str, ContestoRun],
    config: dict[str, str],
) -> dict[str, ContestoRun]:
    """Mappa run->contesto completo; lista o singolo contesto valgono con una run."""
    if isinstance(test, dict):
        if not test:
            raise ValueError("esegui_sweep: nessuna run di test")
        return test
    contesti = [test] if isinstance(test, ContestoRun) else list(test)
    if not contesti:
        raise ValueError("esegui_sweep: nessuna run di test")
    runs = dataset.lista_run(config, "RUNS_TEST")
    if len(contesti) == 1:
        return {runs[0]: contesti[0]}
    if len(runs) != len(contesti):
        raise ValueError(
            "esegui_sweep: con più run in RUNS_TEST serve la mappa run->contesto"
        )
    return dict(zip(runs, contesti))


def _allarmi_per_valore(
    modulo: ModuleType,
    chiave: str,
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    test_per_run: dict[str, ContestoRun],
    configurazione: dict[str, str],
    cal_context: ContestoRun | None,
) -> dict[str, list[Any]]:
    """Allarmi di test per run; sul budget ricalibra il punto operativo su cal."""
    if chiave != "MAX_FALSE_INCIDENTS_PER_HOUR":
        return {
            run: modulo.rileva(train, cal, contesto.eventi, configurazione)
            for run, contesto in test_per_run.items()
        }
    if cal_context is None:
        raise ValueError(
            "esegui_sweep: cal_context richiesto per lo sweep di "
            "MAX_FALSE_INCIDENTS_PER_HOUR"
        )
    stato, punto = prepara_rilevatore(modulo, train, cal, cal_context, configurazione)
    _, allarmi = allarmi_per_contesti(
        modulo,
        stato,
        punto,
        train,
        cal,
        list(test_per_run.values()),
        configurazione,
    )
    return dict(zip(test_per_run, allarmi))


def esegui_sweep(
    config: dict[str, str],
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    test: ContestoRun | list[ContestoRun] | dict[str, ContestoRun],
    root: Path,
    coppie: tuple[tuple[ModuleType, str], ...] = COPPIE_SWEEP,
    cal_context: ContestoRun | None = None,
) -> None:
    """Riusa gli stessi train/cal/test per ogni valore e scrive CSV e PDF in RESULTS_DIR."""
    test_per_run = _contesti_test_per_run(test, config)
    destinazione = root / config["RESULTS_DIR"]
    destinazione.mkdir(parents=True, exist_ok=True)
    righe_operativi: list[tuple[str, RigaSweep]] = []
    for modulo, chiave in coppie:
        righe: list[RigaSweep] = []
        for valore in parse_griglia(config[f"SWEEP_{chiave}"]):
            # Copia shallow: cambia solo il parametro sotto sweep, tutto il resto
            # (seed, percorsi, dataset) resta identico per ogni confronto.
            configurazione = dict(config)
            configurazione[chiave] = valore
            allarmi_per_run = _allarmi_per_valore(
                modulo,
                chiave,
                train,
                cal,
                test_per_run,
                configurazione,
                cal_context,
            )
            metriche_run = aggrega_run(
                [
                    valuta_run(allarmi_per_run[run], contesto, configurazione)
                    for run, contesto in test_per_run.items()
                ],
                configurazione,
            )
            # Stessa vista "matrice" della valutazione ufficiale: incidenti e falsi
            # restano sull'intera run, il recall è quello dei soli episodi matrice.
            metriche = metriche_per_tipo(metriche_run, "matrice", configurazione)
            recall_tier = metriche["recall_tier"]
            riga = RigaSweep(
                chiave,
                valore,
                metriche["falsi_allarmi_ora"],
                metriche["falsi_incidenti_ora"],
                metriche["recall_episodio"],
                recall_tier.get("facile"),
                recall_tier.get("media"),
                recall_tier.get("difficile"),
            )
            righe.append(riga)
            if chiave == "MAX_FALSE_INCIDENTS_PER_HOUR":
                nome_breve = modulo.__name__.rsplit(".", 1)[-1].removeprefix(
                    "rilevatore_"
                ).split("_", 1)[0]
                righe_operativi.append((nome_breve, riga))
        nome = f"sweep_{modulo.__name__.rsplit('.', 1)[-1]}_{chiave}"
        scrivi_csv(destinazione / f"{nome}.csv", righe)
        disegna_grafico(destinazione / f"{nome}.pdf", chiave, righe)
    if righe_operativi:
        scrivi_tabella_punti_operativi(
            destinazione / "sweep_punti_operativi.md", righe_operativi
        )


def main() -> None:
    """Carica una sola volta train/cal/test ed esegue tutte le coppie di sweep."""
    base = Path(__file__).resolve().parents[3]
    config = dataset.load_config(base / "config" / "config.env")
    train, cal, cal_context = prepara_train_cal(config, base)
    test_per_run = {
        run: carica_contesto(run, base, config)
        for run in dataset.lista_run(config, "RUNS_TEST")
    }
    esegui_sweep(config, train, cal, test_per_run, base, cal_context=cal_context)


if __name__ == "__main__":
    main()
