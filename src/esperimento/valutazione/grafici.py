"""Grafico vettoriale delle prestazioni al punto operativo per difficoltà."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .caricamento import _base
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE

NOME_FILE_CONFRONTO = "confronto_punti_operativi.pdf"
NOME_BASELINE = "04_isolation_forest"
TRATTEGGIO_BASELINE = "///"
COLORI = {
    "01_base": "#8C8C8C",
    "02_char_distribution": "#2F6F9F",
    "03_hybrid": "#E07A3F",
    NOME_BASELINE: "#7E57C2",
}


def _serie_metriche(
    risultati: dict[str, Any], metriche_baseline: dict[str, Any] | None
) -> tuple[dict[str, Any], list[str]]:
    """Unisce le metriche dei rilevatori attivi al baseline opzionale."""
    metriche = dict(risultati["metriche_test"])
    nomi = [nome for nome, _modulo, _ in RILEVATORI_MATRICE]
    if metriche_baseline is not None:
        metriche[NOME_BASELINE] = metriche_baseline
        nomi.append(NOME_BASELINE)
    return metriche, nomi


def _percentuale(valore: float) -> str:
    return f"{valore * 100:.0f}%"


def _tasso(valore: float) -> str:
    return f"{valore:.2f}".replace(".", ",") + "/h"


def disegna_confronto_punti_operativi(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
    metriche_baseline: dict[str, Any] | None = None,
) -> Path:
    """Disegna recall, falsi incidenti/ora e mancati rilevamenti al punto operativo.

    Se `metriche_baseline` è fornito aggiunge `04_isolation_forest` come quarto
    rilevatore nel confronto; i chiamanti senza baseline restano invariati.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.gridspec import GridSpec
    from matplotlib.patches import Patch
    from matplotlib.ticker import FixedLocator, NullLocator

    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / NOME_FILE_CONFRONTO
    metriche, nomi = _serie_metriche(risultati, metriche_baseline)
    con_baseline = NOME_BASELINE in nomi
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    etichetta_budget = f"{budget:g}".replace(".", ",")

    with plt.rc_context(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "axes.titlesize": 10,
            "axes.labelsize": 9,
            "axes.axisbelow": True,
            "axes.facecolor": "#FFFFFF",
            "figure.facecolor": "#FFFFFF",
            "axes.edgecolor": "#D1D5DB",
            "axes.linewidth": 0.8,
            "axes.labelcolor": "#4B5563",
            "xtick.color": "#4B5563",
            "ytick.color": "#4B5563",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "grid.color": "#E5E7EB",
            "grid.linewidth": 0.7,
            "grid.linestyle": "-",
            "legend.frameon": False,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    ):
        figura = plt.figure(figsize=(7.2, 7.9 if con_baseline else 7.8))
        griglia = GridSpec(
            2,
            2,
            figure=figura,
            height_ratios=[1.6, 1.0],
            width_ratios=[1.0, 1.25],
            hspace=0.58,
            wspace=0.26,
        )
        assi_recall = figura.add_subplot(griglia[0, :])
        assi_falsi = figura.add_subplot(griglia[1, 0])
        assi_mancati = figura.add_subplot(griglia[1, 1])

        def didascalia(asse: Any, testo: str, y: float) -> None:
            asse.text(
                0.5,
                y,
                testo,
                transform=asse.transAxes,
                ha="center",
                va="top",
                fontsize=7.2,
                style="italic",
                color="#6B7280",
            )

        altezza_baseline = 0.78 if con_baseline else 0.72
        larghezza = altezza_baseline / len(nomi)
        centro = (len(nomi) - 1) / 2
        for indice, nome in enumerate(nomi):
            ascisse = [
                posizione + (indice - centro) * larghezza
                for posizione in range(len(ORDINE_DIFFICOLTA))
            ]
            valori = [
                float(metriche[nome]["recall_tier"].get(tier, 0.0))
                for tier in ORDINE_DIFFICOLTA
            ]
            assi_recall.bar(
                ascisse,
                valori,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_BASELINE if nome == NOME_BASELINE else None,
                zorder=3,
            )
            for x, valore in zip(ascisse, valori):
                assi_recall.text(
                    x,
                    min(valore + 0.025, 1.13),
                    _percentuale(valore),
                    ha="center",
                    va="bottom",
                    fontsize=8,
                    fontweight="bold",
                    color="#1F2937",
                )
        assi_recall.set_xticks(range(len(ORDINE_DIFFICOLTA)))
        assi_recall.set_xticklabels(
            [tier.capitalize() for tier in ORDINE_DIFFICOLTA], fontsize=9
        )
        assi_recall.set_ylim(0.0, 1.2)
        assi_recall.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
        assi_recall.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
        assi_recall.set_ylabel("Recall per episodio")
        assi_recall.set_title(
            "Recall per difficoltà con le soglie adottate",
            loc="left",
            fontweight="bold",
            fontsize=10.5,
            color="#111827",
            pad=10,
        )
        assi_recall.grid(True, axis="y")
        assi_recall.tick_params(axis="both", length=0, pad=5)
        didascalia(
            assi_recall,
            "Più alto è meglio",
            -0.16,
        )

        def disegna_lollipop(
            asse: Any,
            valori: list[float],
            etichette: list[str],
            massimo: float,
            titolo: str,
        ) -> None:
            for posizione in range(len(nomi)):
                if posizione % 2 == 0:
                    asse.axhspan(
                        posizione - 0.5,
                        posizione + 0.5,
                        color="#F8FAFC",
                        zorder=0,
                    )
            for posizione, (nome, valore, etichetta) in enumerate(
                zip(nomi, valori, etichette)
            ):
                colore = COLORI[nome]
                baseline = nome == NOME_BASELINE
                asse.hlines(
                    posizione,
                    0.0,
                    valore,
                    color=colore,
                    linewidth=2.6,
                    linestyles="dashed" if baseline else "solid",
                    zorder=2,
                )
                asse.plot(
                    valore,
                    posizione,
                    marker="D" if baseline else "o",
                    markersize=7.2 if baseline else 8.0,
                    markerfacecolor=colore,
                    markeredgecolor="white",
                    markeredgewidth=1.4,
                    linestyle="none",
                    zorder=3,
                    clip_on=False,
                )
                if massimo and valore / massimo > 0.75:
                    posizione_testo = (-8, 9)
                    allineamento = "right"
                    verticale = "bottom"
                else:
                    posizione_testo = (9, 0)
                    allineamento = "left"
                    verticale = "center"
                asse.annotate(
                    etichetta,
                    (valore, posizione),
                    xytext=posizione_testo,
                    textcoords="offset points",
                    ha=allineamento,
                    va=verticale,
                    fontsize=8,
                    fontweight="bold",
                    color="#111827",
                )
            asse.set_yticks(list(range(len(nomi))))
            asse.set_xlim(0.0, massimo * 1.45)
            asse.set_title(
                titolo,
                loc="left",
                fontweight="bold",
                fontsize=9.8,
                color="#111827",
                pad=10,
            )
            asse.grid(True, axis="x")
            asse.tick_params(axis="both", length=0, pad=5)

        valori_falsi = [float(metriche[nome]["falsi_incidenti_ora"]) for nome in nomi]
        massimo_falsi = max(valori_falsi + [budget])
        disegna_lollipop(
            assi_falsi,
            valori_falsi,
            [_tasso(valore) for valore in valori_falsi],
            massimo_falsi,
            "Falsi incidenti/ora",
        )
        assi_falsi.set_yticklabels(nomi, fontfamily="monospace", fontsize=8)
        assi_falsi.invert_yaxis()
        assi_falsi.set_xscale("symlog", linthresh=1.0, linscale=0.8)
        assi_falsi.xaxis.set_major_locator(FixedLocator([0, 1, 10, 100]))
        assi_falsi.xaxis.set_minor_locator(NullLocator())
        assi_falsi.set_xticklabels(["0", "1", "10", "100"])
        assi_falsi.axvspan(0, budget, color="#10B981", alpha=0.08, zorder=0.5)
        assi_falsi.axvline(
            budget, color="#059669", linestyle="--", linewidth=1.2, zorder=1
        )
        assi_falsi.text(
            budget,
            1.04,
            f" budget {etichetta_budget}/h",
            transform=assi_falsi.get_xaxis_transform(),
            fontsize=7.5,
            fontweight="bold",
            color="#047857",
            ha="left",
            va="top",
        )
        didascalia(
            assi_falsi,
            "Più basso è meglio",
            -0.34,
        )

        massimo_mancati = max(
            [
                float(metriche[nome].get("episodi_mancati_tier", {}).get(tier, 0))
                for nome in nomi
                for tier in ORDINE_DIFFICOLTA
            ]
            + [1.0]
        )
        for indice, nome in enumerate(nomi):
            ascisse = [
                posizione + (indice - centro) * larghezza
                for posizione in range(len(ORDINE_DIFFICOLTA))
            ]
            valori_mancati = [
                float(metriche[nome].get("episodi_mancati_tier", {}).get(tier, 0))
                for tier in ORDINE_DIFFICOLTA
            ]
            assi_mancati.bar(
                ascisse,
                valori_mancati,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_BASELINE if nome == NOME_BASELINE else None,
                zorder=3,
            )
            for x, valore in zip(ascisse, valori_mancati):
                assi_mancati.text(
                    x,
                    valore + massimo_mancati * 0.02,
                    f"{valore:.0f}",
                    ha="center",
                    va="bottom",
                    fontsize=7.5,
                    fontweight="bold",
                    color="#1F2937",
                )
        totali_tier = metriche[nomi[0]].get("episodi_totali_tier", {})
        assi_mancati.set_xticks(range(len(ORDINE_DIFFICOLTA)))
        assi_mancati.set_xticklabels(
            [
                f"{tier.capitalize()}\n(n={totali_tier.get(tier, 0)})"
                for tier in ORDINE_DIFFICOLTA
            ],
            fontsize=8,
        )
        assi_mancati.set_ylim(0.0, massimo_mancati * 1.22)
        assi_mancati.set_ylabel("Episodi mancati")
        assi_mancati.set_title(
            "Mancati rilevamenti per difficoltà",
            loc="left",
            fontweight="bold",
            fontsize=9.8,
            color="#111827",
            pad=10,
        )
        assi_mancati.grid(True, axis="y")
        assi_mancati.tick_params(axis="both", length=0, pad=5)
        didascalia(
            assi_mancati,
            "Più basso è meglio",
            -0.40,
        )

        maniglie = [
            Patch(
                facecolor=COLORI[nome],
                edgecolor="white",
                hatch=TRATTEGGIO_BASELINE if nome == NOME_BASELINE else None,
                label=nome,
            )
            for nome in nomi
        ]
        figura.legend(
            handles=maniglie,
            loc="upper center",
            ncol=2 if con_baseline else 3,
            bbox_to_anchor=(0.5, 1.0),
            frameon=True,
            fancybox=True,
            facecolor="#FFFFFF",
            edgecolor="#E5E7EB",
            framealpha=0.95,
            borderpad=0.7,
            handlelength=1.2,
            handletextpad=0.6,
            columnspacing=1.6,
            prop={"family": "monospace", "size": 8.5},
        )
        figura.subplots_adjust(
            left=0.12,
            right=0.99,
            bottom=0.18,
            top=0.87 if con_baseline else 0.89,
            hspace=0.58,
            wspace=0.26,
        )
        figura.savefig(
            percorso,
            bbox_inches="tight",
            pad_inches=0.18,
            metadata={
                "Title": "Prestazioni con le soglie adottate: recall, falsi incidenti e mancati rilevamenti"
            },
        )
        plt.close(figura)
    return percorso
