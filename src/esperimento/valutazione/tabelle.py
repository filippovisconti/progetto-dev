"""Formattazione e scrittura delle tabelle Markdown della valutazione."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.admin.formattazione import formatta_metrica, formatta_probabilita

from .caricamento import _base
from .compatibilita import scegli_vincitore
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE


def _formatta_soglie(punto: dict[str, Any]) -> str:
    """Soglia singola o elenco ordinato `componente=soglia` per 03_hybrid."""
    if "soglie" in punto:
        return ", ".join(
            f"{nome}={formatta_metrica(float(valore))}"
            for nome, valore in sorted(punto["soglie"].items())
        )
    return formatta_metrica(float(punto["soglia"]))


def _leggi_falsi_incidenti(metriche: dict[str, Any]) -> str:
    """Affianca al tasso la lettura umana: un falso incidente ogni N minuti."""
    valore = formatta_metrica(float(metriche["falsi_incidenti_ora"]))
    minuti = metriche["minuti_per_falso_incidente"]
    if minuti is None:
        return f"{valore} (nessuno)"
    return f"{valore} (1 ogni {float(minuti):.1f} min)"


def _righe_criteri(criteri: dict[str, Any]) -> list[str]:
    righe = ["| criterio | valore | soglia | esito |", "| --- | --- | --- | --- |"]
    for nome in ("hard", "macro", "easy", "medium"):
        voce = criteri[nome]
        righe.append(
            f"| {nome} | {formatta_metrica(float(voce['delta']))} | "
            f"{formatta_metrica(float(voce['soglia']))} | "
            f"{formatta_metrica(bool(voce['esito']))} |"
        )
    budget = criteri["budget"]
    dettaglio = ", ".join(
        f"{nome}={'ok' if esito else 'fuori'}"
        for nome, esito in sorted(budget["per_rilevatore"].items())
    )
    righe.append(
        f"| budget falsi incidenti/ora | {dettaglio} | "
        f"<= {formatta_metrica(float(budget['soglia']))} | "
        f"{formatta_metrica(bool(budget['esito']))} |"
    )
    return righe


def _righe_bootstrap(bootstrap: dict[str, Any]) -> list[str]:
    righe = [
        "| modalità | delta | IC inf | IC sup | p-value | episodi |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for modalita in ("hard", "macro"):
        voce = bootstrap[modalita]
        righe.append(
            f"| {modalita} | {formatta_metrica(float(voce['delta']))} | "
            f"{formatta_metrica(float(voce['ic_inf']))} | "
            f"{formatta_metrica(float(voce['ic_sup']))} | "
            f"{formatta_probabilita(float(voce['p_value']))} | {voce['n_episodi']} |"
        )
    return righe


def scrivi_tabella_valutazione(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/tabella_valutazione.md` da dati reali (nessun numero a mano)."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_valutazione.md"
    righe = [
        "## Tabella di valutazione (D28)",
        "",
        ("| rilevatore | punto operativo | falsi incidenti/ora | falsi incidenti/ora val | "
        "entro budget | precision incidenti | precision allarmi | "
        "falsi allarmi/1000 richieste normali | "
        "recall episodi (mancati/totale) | ritardo medio (s) | falsi allarmi/ora (D22) | "
        "spiegabilità |"),
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        metriche = risultati["metriche_test"][nome]
        punto = risultati["rilevatori"][nome]["punto_operativo"]
        spiegabile, motivo = risultati["rilevatori"][nome]["spiegabilita"]
        tipo_visualizzato = (
            "calibrato su validazione"
            if punto["tipo"] == "calibrato_su_val"
            else punto["tipo"]
        )
        if "soglie" in punto:
            descrizione = f"{tipo_visualizzato} soglie=({_formatta_soglie(punto)})"
        else:
            descrizione = f"{tipo_visualizzato} soglia={_formatta_soglie(punto)}"
        if punto["tipo"] == "regola_fissa":
            descrizione = (
                f"regola fissa soglia={formatta_metrica(float(punto['soglia']))}"
                f" ({punto['motivo']})"
            )
        righe.append(
            f"| {nome} | {descrizione} | "
            f"{_leggi_falsi_incidenti(metriche)} | "
            f"{formatta_metrica(float(punto['falsi_incidenti_ora_val']))} | "
            f"{formatta_metrica(bool(metriche['falsi_incidenti_ora'] <= budget))} | "
            f"{formatta_metrica(float(metriche['precision_incidenti']))} | "
            f"{formatta_metrica(float(metriche['precision_allarmi']))} | "
            f"{formatta_metrica(float(metriche['falsi_allarmi_per_1000_richieste_normali']))} | "
            f"{formatta_metrica(float(metriche['recall_episodio']))} "
            f"({metriche['episodi_non_rilevati']}/{metriche['episodi_totali']} mancati) | "
            f"{formatta_metrica(float(metriche['ritardo_medio']))} | "
            f"{formatta_metrica(float(metriche['falsi_allarmi_ora']))} | "
            f"{'sì' if spiegabile else 'no'} ({motivo}) |"
        )
    righe.extend(
        [
            "",
            (
                "Nota: falsi allarmi/1000 richieste normali conta solo gli allarmi su richieste "
                "normali; precision allarmi = allarmi non falsi / allarmi totali; "
                "tra parentesi nella colonna del recall sono gli episodi senza alcun allarme "
                "sugli attacchi (mancati/totale); "
                "l'intervallo tra parentesi è il tempo medio di traffico normale tra falsi "
                "incidenti. I falsi incidenti/ora restano il criterio primario, i falsi "
                "allarmi/ora (D22) quello secondario."
            ),
        ]
    )
    righe.extend(["", "### Criteri D28", ""])
    righe.extend(_righe_criteri(risultati["criteri"]))
    righe.extend(["", "### Bootstrap appaiato sugli episodi", ""])
    righe.extend(_righe_bootstrap(risultati["bootstrap"]))
    righe.append(
        f"\nSeed bootstrap={config['SEED_BOOTSTRAP']}, "
        f"resample={config['BOOTSTRAP_RESAMPLES']}, "
        f"alpha={formatta_probabilita(float(config['BOOTSTRAP_ALPHA']))}."
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def scrivi_tabella_confronto(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/tabella_confronto.md`: matrice 3×3, famiglie, challenge, curva."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_confronto.md"
    metriche = risultati["metriche_test"]
    righe = [
        "## Confronto 3×3 rilevatore × difficoltà (D25–D28)",
        "",
        "### Matrice principale",
        "",
        "| rilevatore | facile | media | difficile | macro | falsi allarmi/ora (D22) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        tier = metriche[nome]["recall_tier"]
        valori = [
            float(tier.get(t, 0.0)) for t in ORDINE_DIFFICOLTA if t in tier
        ]
        macro = sum(valori) / len(valori) if valori else 0.0
        righe.append(
            f"| {nome} | "
            + " | ".join(formatta_metrica(float(tier.get(t, 0.0))) for t in ORDINE_DIFFICOLTA)
            + f" | {formatta_metrica(macro)} | "
            f"{formatta_metrica(float(metriche[nome]['falsi_allarmi_ora']))} |"
        )
    righe.extend(["", "### Per famiglia", ""])
    # Le famiglie si ricavano dalle righe episodio; ordine alfabetico stabile.
    famiglie = sorted(
        {
            voce
            for nome in metriche
            for voce in metriche[nome]["recall_famiglia"]
        }
    )
    righe.append("| famiglia | " + " | ".join(n for n, _, _ in RILEVATORI_MATRICE) + " |")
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
    righe.extend(["", "### Challenge (appendice)", ""])
    challenge = risultati["metriche_challenge"]
    if any(challenge[nome] is not None for nome, _, _ in RILEVATORI_MATRICE):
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
                    formatta_metrica(
                        float(challenge[nome]["recall_categoria"].get(categoria, 0.0))
                        if challenge[nome] is not None
                        else 0.0
                    )
                    for nome, _, _ in RILEVATORI_MATRICE
                )
                + " |"
            )
        righe.append(
            "| *tutti* | "
            + " | ".join(
                formatta_metrica(
                    float(challenge[nome]["recall_episodio"])
                    if challenge[nome] is not None
                    else 0.0
                )
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    else:
        righe.append("Nessuna run challenge configurata.")
    righe.extend(["", "### Curva recall–falsi incidenti/ora per tier", ""])
    righe.append(
        "| rilevatore | percentile | soglia | falsi incidenti/ora | "
        "recall facile | recall media | recall difficile |"
    )
    righe.append("| --- | --- | --- | --- | --- | --- | --- |")
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        for punto in risultati["curve"][nome]:
            tier = punto["recall_tier"]
            percentile = (
                "regola fissa"
                if punto.get("regola_fissa")
                else formatta_metrica(float(punto["percentile"]))
            )
            righe.append(
                f"| {nome} | {percentile} | "
                f"{_formatta_soglie(punto)} | "
                f"{formatta_metrica(float(punto['falsi_incidenti_ora']))} | "
                + " | ".join(
                    formatta_metrica(float(tier.get(t, 0.0))) for t in ORDINE_DIFFICOLTA
                )
                + " |"
            )
    # D22 resta colonna secondaria: il vincitore è calcolato solo su FA/ora e recall.
    risultati_d22 = {
        nome: {
            "falsi_allarmi_ora": metriche[nome]["falsi_allarmi_ora"],
            "recall_episodio": metriche[nome]["recall_episodio"],
            "entro_budget": metriche[nome]["falsi_allarmi_ora"]
            <= float(config["MAX_FA_PER_HOUR"]),
            "ritardo": metriche[nome]["ritardo_medio"],
            "spiegabilita": risultati["rilevatori"][nome]["spiegabilita"][0],
        }
        for nome, _, _ in RILEVATORI_MATRICE
    }
    vincitore_d22 = scegli_vincitore(risultati_d22, config)
    righe.extend(
        [
            "",
            (f"Colonna secondaria D22: vincitore={vincitore_d22 or 'nessuno'} "
            f"(budget FA/ora={formatta_metrica(float(config['MAX_FA_PER_HOUR']))})."),
        ]
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def stampa_criteri(risultati: dict[str, Any]) -> None:
    """Stampa i criteri D28 verificati (usato dalla CLI)."""
    for riga in _righe_criteri(risultati["criteri"]):
        print(riga)
    for riga in _righe_bootstrap(risultati["bootstrap"]):
        print(riga)
