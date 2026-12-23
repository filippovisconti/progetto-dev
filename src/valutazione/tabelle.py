"""Formattazione e scrittura delle tabelle Markdown della valutazione."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .caricamento import _base
from .compatibilita import scegli_vincitore
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE


def _fmt(valore: Any, config: dict[str, str]) -> str:
    decimali = int(config.get("SCORE_DECIMAL_PLACES", "4"))
    if isinstance(valore, bool):
        return "sì" if valore else "no"
    if valore is None:
        return "—"
    if isinstance(valore, int):
        return str(valore)
    if isinstance(valore, float):
        return f"{valore:.{decimali}f}"
    return str(valore)


def _leggi_falsi_incidenti(metriche: dict[str, Any], config: dict[str, str]) -> str:
    """Affianca al tasso la lettura umana: un falso incidente ogni N minuti."""
    valore = _fmt(float(metriche["falsi_incidenti_ora"]), config)
    minuti = metriche["minuti_per_falso_incidente"]
    if minuti is None:
        return f"{valore} (nessuno)"
    return f"{valore} (1 ogni {float(minuti):.1f} min)"


def _righe_criteri(criteri: dict[str, Any], config: dict[str, str]) -> list[str]:
    righe = ["| criterio | valore | soglia | esito |", "| --- | --- | --- | --- |"]
    for nome in ("hard", "macro", "easy", "medium"):
        voce = criteri[nome]
        righe.append(
            f"| {nome} | {_fmt(float(voce['delta']), config)} | "
            f"{_fmt(float(voce['soglia']), config)} | {_fmt(bool(voce['esito']), config)} |"
        )
    budget = criteri["budget"]
    dettaglio = ", ".join(
        f"{nome}={'ok' if esito else 'fuori'}"
        for nome, esito in sorted(budget["per_rilevatore"].items())
    )
    righe.append(
        f"| budget falsi incidenti/ora | {dettaglio} | "
        f"<= {_fmt(float(budget['soglia']), config)} | "
        f"{_fmt(bool(budget['esito']), config)} |"
    )
    return righe


def _righe_bootstrap(bootstrap: dict[str, Any], config: dict[str, str]) -> list[str]:
    righe = [
        "| modalità | delta | IC inf | IC sup | p-value | episodi |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for modalita in ("hard", "macro"):
        voce = bootstrap[modalita]
        righe.append(
            f"| {modalita} | {_fmt(float(voce['delta']), config)} | "
            f"{_fmt(float(voce['ic_inf']), config)} | "
            f"{_fmt(float(voce['ic_sup']), config)} | "
            f"{_fmt(float(voce['p_value']), config)} | {voce['n_episodi']} |"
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
        "# Tabella di valutazione (D28)",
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
        descrizione = (
            f"{punto['tipo']} soglia={_fmt(float(punto['soglia']), config)}"
        )
        if punto["tipo"] == "regola_fissa":
            descrizione = (
                f"regola fissa soglia={_fmt(float(punto['soglia']), config)}"
                f" ({punto['motivo']})"
            )
        righe.append(
            f"| {nome} | {descrizione} | "
            f"{_leggi_falsi_incidenti(metriche, config)} | "
            f"{_fmt(float(punto['falsi_incidenti_ora_val']), config)} | "
            f"{_fmt(bool(metriche['falsi_incidenti_ora'] <= budget), config)} | "
            f"{_fmt(float(metriche['precision_incidenti']), config)} | "
            f"{_fmt(float(metriche['precision_allarmi']), config)} | "
            f"{_fmt(float(metriche['falsi_allarmi_per_1000_richieste_normali']), config)} | "
            f"{_fmt(float(metriche['recall_episodio']), config)} "
            f"({metriche['episodi_non_rilevati']}/{metriche['episodi_totali']} mancati) | "
            f"{_fmt(float(metriche['ritardo_medio']), config)} | "
            f"{_fmt(float(metriche['falsi_allarmi_ora']), config)} | "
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
    righe.extend(["", "## Criteri D28", ""])
    righe.extend(_righe_criteri(risultati["criteri"], config))
    righe.extend(["", "## Bootstrap appaiato sugli episodi", ""])
    righe.extend(_righe_bootstrap(risultati["bootstrap"], config))
    righe.append(
        f"\nSeed bootstrap={config['SEED_BOOTSTRAP']}, "
        f"resample={config['BOOTSTRAP_RESAMPLES']}, "
        f"alpha={config['BOOTSTRAP_ALPHA']}."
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
        "# Confronto 3×3 rilevatore × difficoltà (D25–D28)",
        "",
        "## Matrice principale",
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
            + " | ".join(_fmt(float(tier.get(t, 0.0)), config) for t in ORDINE_DIFFICOLTA)
            + f" | {_fmt(macro, config)} | "
            f"{_fmt(float(metriche[nome]['falsi_allarmi_ora']), config)} |"
        )
    righe.extend(["", "## Per famiglia", ""])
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
                _fmt(float(metriche[nome]["recall_famiglia"].get(famiglia, 0.0)), config)
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    righe.extend(["", "## Challenge (appendice)", ""])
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
                    _fmt(
                        float(challenge[nome]["recall_categoria"].get(categoria, 0.0))
                        if challenge[nome] is not None
                        else 0.0,
                        config,
                    )
                    for nome, _, _ in RILEVATORI_MATRICE
                )
                + " |"
            )
        righe.append(
            "| *tutti* | "
            + " | ".join(
                _fmt(
                    float(challenge[nome]["recall_episodio"])
                    if challenge[nome] is not None
                    else 0.0,
                    config,
                )
                for nome, _, _ in RILEVATORI_MATRICE
            )
            + " |"
        )
    else:
        righe.append("Nessuna run challenge configurata.")
    righe.extend(["", "## Curva recall–falsi incidenti/ora per tier", ""])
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
                else _fmt(float(punto["percentile"]), config)
            )
            righe.append(
                f"| {nome} | {percentile} | {_fmt(float(punto['soglia']), config)} | "
                f"{_fmt(float(punto['falsi_incidenti_ora']), config)} | "
                + " | ".join(
                    _fmt(float(tier.get(t, 0.0)), config) for t in ORDINE_DIFFICOLTA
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
            f"(budget FA/ora={config['MAX_FA_PER_HOUR']})."),
        ]
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def stampa_criteri(risultati: dict[str, Any], config: dict[str, str]) -> None:
    """Stampa i criteri D28 verificati (usato dalla CLI)."""
    for riga in _righe_criteri(risultati["criteri"], config):
        print(riga)
    for riga in _righe_bootstrap(risultati["bootstrap"], config):
        print(riga)
