"""Grafico vettoriale delle prestazioni al punto operativo per difficoltà."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .caricamento import _base
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE

NOME_FILE_CONFRONTO = "confronto_punti_operativi.pdf"
NOME_OPACO = "04_isolation_forest"
TRATTEGGIO_OPACO = "///"
COLORI = {
    "01_base": "#8C8C8C",
    "02_char_distribution": "#2F6F9F",
    "03_hybrid": "#E07A3F",
    NOME_OPACO: "#7E57C2",
}


def _serie_metriche(
    risultati: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """Metriche dei quattro rilevatori della matrice in ordine fisso."""
    metriche = dict(risultati["metriche_test"])
    nomi = [nome for nome, _modulo, _ in RILEVATORI_MATRICE]
    for nome in nomi:
        if nome not in metriche:
            raise KeyError(f"grafici: metriche mancanti per {nome}")
    return metriche, nomi


def _percentuale(valore: float) -> str:
    return f"{valore * 100:.0f}%"


def _tasso(valore: float) -> str:
    return f"{valore:.2f}".replace(".", ",") + "/h"


def _errori_asimmetrici(
    valore: float,
    inf: float | None,
    sup: float | None,
    limite_sup: float | None = None,
) -> tuple[float, float] | None:
    """Barra d'errore (sotto, sopra) da un IC; estremi ritagliati in [0, limite_sup]."""
    if inf is None or sup is None:
        return None
    massimo = float("inf") if limite_sup is None else limite_sup
    inf_ic = min(max(0.0, float(inf)), massimo)
    sup_ic = min(max(0.0, float(sup)), massimo)
    return max(0.0, valore - inf_ic), max(0.0, sup_ic - valore)


def disegna_confronto_punti_operativi(
    risultati: dict[str, Any],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Disegna recall, falsi incidenti/ora e mancati rilevamenti dei quattro rilevatori."""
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
    metriche, nomi = _serie_metriche(risultati)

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
        figura = plt.figure(figsize=(7.2, 7.9))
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

        altezza_barre = 0.78
        larghezza = altezza_barre / len(nomi)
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
            ic_tier = metriche[nome].get("recall_tier_ic") or {}
            errori = []
            for tier, valore in zip(ORDINE_DIFFICOLTA, valori):
                ic = ic_tier.get(tier) or {}
                errori.append(
                    _errori_asimmetrici(valore, ic.get("inf"), ic.get("sup"), 1.0)
                )
            assi_recall.bar(
                ascisse,
                valori,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                zorder=3,
            )
            validi = [
                (x, valore, errore)
                for x, valore, errore in zip(ascisse, valori, errori)
                if errore is not None
            ]
            if validi:
                assi_recall.errorbar(
                    [x for x, _valore, _errore in validi],
                    [valore for _x, valore, _errore in validi],
                    yerr=[
                        [errore[0] for _x, _valore, errore in validi],
                        [errore[1] for _x, _valore, errore in validi],
                    ],
                    fmt="none",
                    ecolor="#111827",
                    elinewidth=1.0,
                    capsize=2.5,
                    capthick=1.0,
                    zorder=5,
                )
            for x, valore, errore in zip(ascisse, valori, errori):
                tetto = valore + (errore[1] if errore else 0.0)
                assi_recall.text(
                    x,
                    min(tetto + 0.04, 1.15),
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
            errori: list[tuple[float, float] | None],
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
            for posizione, (nome, valore, etichetta, errore) in enumerate(
                zip(nomi, valori, etichette, errori)
            ):
                colore = COLORI[nome]
                opaco = nome == NOME_OPACO
                asse.hlines(
                    posizione,
                    0.0,
                    valore,
                    color=colore,
                    linewidth=2.6,
                    linestyles="dashed" if opaco else "solid",
                    zorder=2,
                )
                asse.plot(
                    valore,
                    posizione,
                    marker="D" if opaco else "o",
                    markersize=7.2 if opaco else 8.0,
                    markerfacecolor=colore,
                    markeredgecolor="white",
                    markeredgewidth=1.4,
                    linestyle="none",
                    zorder=3,
                    clip_on=False,
                )
                if errore is not None:
                    asse.errorbar(
                        valore,
                        posizione,
                        xerr=[[errore[0]], [errore[1]]],
                        fmt="none",
                        ecolor="#111827",
                        elinewidth=1.0,
                        capsize=2.5,
                        capthick=1.0,
                        zorder=5,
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
        errori_falsi = [
            _errori_asimmetrici(
                float(metriche[nome]["falsi_incidenti_ora"]),
                metriche[nome].get("falsi_incidenti_ora_ic_inf"),
                metriche[nome].get("falsi_incidenti_ora_ic_sup"),
            )
            for nome in nomi
        ]
        massimo_falsi = max(
            valori_falsi
            + [
                valore + (errore[1] if errore else 0.0)
                for valore, errore in zip(valori_falsi, errori_falsi)
            ]
            + [1.0]
        )
        disegna_lollipop(
            assi_falsi,
            valori_falsi,
            [_tasso(valore) for valore in valori_falsi],
            errori_falsi,
            massimo_falsi,
            "Falsi incidenti/ora",
        )
        assi_falsi.set_yticklabels(nomi, fontfamily="monospace", fontsize=8)
        assi_falsi.invert_yaxis()
        assi_falsi.set_xscale("symlog", linthresh=1.0, linscale=0.8)
        assi_falsi.xaxis.set_major_locator(FixedLocator([0, 1, 10, 100]))
        assi_falsi.xaxis.set_minor_locator(NullLocator())
        assi_falsi.set_xticklabels(["0", "1", "10", "100"])
        didascalia(
            assi_falsi,
            "Più basso è meglio",
            -0.34,
        )

        valori_mancati = {
            nome: [
                float(metriche[nome].get("episodi_mancati_tier", {}).get(tier, 0))
                for tier in ORDINE_DIFFICOLTA
            ]
            for nome in nomi
        }
        errori_mancati: dict[str, list[tuple[float, float] | None]] = {}
        for nome in nomi:
            ic_tier = metriche[nome].get("recall_tier_ic") or {}
            totali_nome = metriche[nome].get("episodi_totali_tier") or {}
            errori = []
            for tier, valore in zip(ORDINE_DIFFICOLTA, valori_mancati[nome]):
                ic = ic_tier.get(tier) or {}
                totali = totali_nome.get(tier)
                inf = ic.get("inf")
                sup = ic.get("sup")
                if totali and inf is not None and sup is not None:
                    totale = float(totali)
                    # IC dei mancati derivato da quello del recall: totale*(1 - recall).
                    errore = _errori_asimmetrici(
                        valore,
                        totale * (1.0 - float(sup)),
                        totale * (1.0 - float(inf)),
                        totale,
                    )
                else:
                    errore = None
                errori.append(errore)
            errori_mancati[nome] = errori
        massimo_mancati = max(
            [
                valore + (errore[1] if errore else 0.0)
                for nome in nomi
                for valore, errore in zip(valori_mancati[nome], errori_mancati[nome])
            ]
            + [1.0]
        )
        for indice, nome in enumerate(nomi):
            ascisse = [
                posizione + (indice - centro) * larghezza
                for posizione in range(len(ORDINE_DIFFICOLTA))
            ]
            valori_mancati_nome = valori_mancati[nome]
            errori_nome = errori_mancati[nome]
            assi_mancati.bar(
                ascisse,
                valori_mancati_nome,
                width=larghezza,
                color=COLORI[nome],
                edgecolor="white",
                linewidth=1.2,
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                zorder=3,
            )
            validi = [
                (x, valore, errore)
                for x, valore, errore in zip(ascisse, valori_mancati_nome, errori_nome)
                if errore is not None
            ]
            if validi:
                assi_mancati.errorbar(
                    [x for x, _valore, _errore in validi],
                    [valore for _x, valore, _errore in validi],
                    yerr=[
                        [errore[0] for _x, _valore, errore in validi],
                        [errore[1] for _x, _valore, errore in validi],
                    ],
                    fmt="none",
                    ecolor="#111827",
                    elinewidth=1.0,
                    capsize=2.5,
                    capthick=1.0,
                    zorder=5,
                )
            for x, valore, errore in zip(ascisse, valori_mancati_nome, errori_nome):
                tetto = valore + (errore[1] if errore else 0.0)
                assi_mancati.text(
                    x,
                    tetto + massimo_mancati * 0.03,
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
                hatch=TRATTEGGIO_OPACO if nome == NOME_OPACO else None,
                label=nome,
            )
            for nome in nomi
        ]
        figura.legend(
            handles=maniglie,
            loc="upper center",
            ncol=2,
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
            top=0.87,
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
