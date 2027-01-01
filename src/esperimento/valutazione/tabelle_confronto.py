"""Formattazione e scrittura delle tabelle di confronto e figura della valutazione."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.esperimento.formattazione import formatta_metrica

from .caricamento import _base
from .compatibilita import scegli_vincitore
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE
from .grafici import NOME_FILE_CONFRONTO, _serie_metriche
from .tabelle_valutazione import (
    _cella_challenge_categoria,
    _cella_challenge_totale,
    _cella_falsi_incidenti,
    _cella_ritardi,
    _livello_ic,
    _righe_discussione,
)


def _didascalia_figura(risultati: dict[str, Any]) -> str:
    """Alt-text della figura coerente con i rilevatori effettivamente disegnati."""
    _, nomi = _serie_metriche(risultati)
    elenco = (
        f"{', '.join(nomi[:-1])} e {nomi[-1]}" if len(nomi) > 1 else nomi[0]
    )
    return (
        "![Confronto con le soglie adottate: in alto i recall per difficoltà dei "
        f"rilevatori {elenco}; al centro i falsi incidenti/ora (totali) e in basso "
        "i mancati rilevamenti per difficoltà, con intervalli di confidenza al 95%]"
        f"(results/{NOME_FILE_CONFRONTO}){{width=100%}}"
    )


def scrivi_tabelle_confronto(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> tuple[Path, Path, Path, Path, Path]:
    """Scrive le tabelle di confronto e la figura in file separati."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso_difficolta = cartella / "confronto_difficolta.md"
    percorso_famiglie = cartella / "confronto_famiglie.md"
    percorso_challenge = cartella / "confronto_challenge.md"
    percorso_gobuster = cartella / "confronto_gobuster.md"
    percorso_figura = cartella / "confronto_figura.md"
    metriche = risultati["metriche_test"]
    righe = [
        "```{=latex}",
        r"\smallskip",
        "```",
        "",
        "| rilevatore | facile | media | difficile | falsi allarmi/ora |",
        "| --- | --- | --- | --- | --- |",
    ]
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        tier = metriche[nome]["recall_tier"]
        righe.append(
            f"| {nome} | "
            + " | ".join(
                formatta_metrica(float(tier.get(t, 0.0))) for t in ORDINE_DIFFICOLTA
            )
            + f" | {formatta_metrica(float(metriche[nome]['falsi_allarmi_ora']))} |"
        )
    righe.extend(
        [
            "",
            "Table: Confronto rilevatore × difficoltà: recall e falsi allarmi/ora.",
            "",
            (
                "Recall per difficoltà = quota di episodi rilevati (da 0 a 1); "
                "falsi allarmi/ora = falsi allarmi per ora di traffico normale "
                "(unità: 1/h)."
            ),
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    righe_difficolta = righe
    righe = []
    # Le famiglie si ricavano dalle righe episodio; ordine alfabetico stabile.
    famiglie = sorted(
        {voce for nome in metriche for voce in metriche[nome]["recall_famiglia"]}
    )
    righe.append(
        "| famiglia | " + " | ".join(n for n, _, _ in RILEVATORI_MATRICE) + " |"
    )
    righe.append("| --- |" + " --- |" * len(RILEVATORI_MATRICE))
    for famiglia in famiglie:
        righe.append(
            f"| {famiglia} | "
            + " | ".join(
                formatta_metrica(
                    float(metriche[nome]["recall_famiglia"].get(famiglia, 0.0))
                )
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    righe.extend(
        [
            "",
            "Table: Recall per famiglia di attacco.",
            "",
            "Recall = quota di episodi rilevati per famiglia (da 0 a 1).",
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    righe_famiglie = righe
    righe = []
    livello = _livello_ic(config)
    challenge = risultati["metriche_challenge"]
    if any(
        int(challenge[nome].get("episodi_totali", 0)) > 0
        for nome, _, _ in RILEVATORI_MATRICE
    ):
        righe.append(
            "| categoria OWASP | "
            + " | ".join(n for n, _, _ in RILEVATORI_MATRICE)
            + " |"
        )
        righe.append("| --- |" + " --- |" * len(RILEVATORI_MATRICE))
        categorie = sorted(
            {
                voce
                for nome, _, _ in RILEVATORI_MATRICE
                if challenge[nome] is not None
                for voce in challenge[nome]["recall_categoria"]
            }
        )
        for categoria in categorie:
            righe.append(
                f"| {categoria} | "
                + " | ".join(
                    _cella_challenge_categoria(challenge[nome], categoria)
                    for nome, _, _ in RILEVATORI_MATRICE
                )
                + " |"
            )
        righe.append(
            "| *tutti* | "
            + " | ".join(
                _cella_challenge_totale(challenge[nome])
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
        righe.extend(
            [
                "",
                "Table: Recall per categoria OWASP sulle challenge.",
                "",
                (
                    f"Recall = quota di episodi rilevati (da 0 a 1); IC {livello} "
                    "esatto (Clopper-Pearson) tra parentesi quadre; tra parentesi "
                    "tonde gli episodi rilevati/totale."
                ),
                "",
                "```{=latex}",
                r"\smallskip",
                "```",
                "",
            ]
        )
    else:
        righe.append("Nessun episodio challenge nella run di test.")
    righe_challenge = righe
    righe = []
    gobuster = risultati["metriche_gobuster"]
    righe.extend(
        [
            (
                f"| rilevatore | falsi incidenti/ora [IC {livello}] | "
                f"recall gobuster [IC {livello}] (rilevati/totale) | "
                "ritardo gobuster (s) media/mediana/p95 |"
            ),
            "| --- | --- | --- | --- |",
        ]
    )
    for nome, _, _ in RILEVATORI_MATRICE:
        metriche_nome = gobuster[nome]
        righe.append(
            f"| {nome} | {_cella_falsi_incidenti(metriche_nome)} | "
            f"{_cella_challenge_totale(metriche_nome)} | "
            f"{_cella_ritardi(metriche_nome)} |"
        )
    righe.extend(
        [
            "",
            "Table: Riepilogo degli episodi gobuster nella run di test.",
            "",
            (
                f"Recall = quota di episodi rilevati (da 0 a 1), con IC {livello} "
                "esatto (Clopper-Pearson) e conteggio rilevati/totale tra parentesi "
                "tonde; falsi incidenti/ora = falsi incidenti per ora di traffico "
                "normale, con IC di Poisson e conteggio falsi/totale incidenti tra "
                "parentesi tonde. Ritardo in secondi sui soli episodi rilevati "
                "(media/mediana/p95); «n.d.» = non applicabile quando il rilevatore "
                "non rileva alcun episodio gobuster."
            ),
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    righe_gobuster = righe
    righe = []
    risultati_secondari = {
        nome: {
            "recall_episodio": metriche[nome]["recall_episodio"],
            "ritardo": metriche[nome]["ritardo_medio"],
            "spiegabilita": risultati["rilevatori"][nome]["spiegabilita"][0],
        }
        for nome, _, _ in RILEVATORI_MATRICE
    }
    vincitore = scegli_vincitore(risultati_secondari, config)
    nota = (
        f"Tra i rilevatori, {vincitore} ha il recall per episodio più alto."
        if vincitore is not None
        else "Nessun rilevatore da confrontare."
    )
    righe_difficolta.extend(
        ["", nota, ""]
        + _righe_discussione(risultati)
        + ["", "```{=latex}", r"\par\medskip", "```"]
    )
    righe.extend(
        [
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
            _didascalia_figura(risultati),
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    for percorso, contenuto in (
        (percorso_difficolta, righe_difficolta),
        (percorso_famiglie, righe_famiglie),
        (percorso_challenge, righe_challenge),
        (percorso_gobuster, righe_gobuster),
        (percorso_figura, righe),
    ):
        percorso.write_text("\n".join(contenuto) + "\n", encoding="utf-8")
    return (
        percorso_difficolta,
        percorso_famiglie,
        percorso_challenge,
        percorso_gobuster,
        percorso_figura,
    )
