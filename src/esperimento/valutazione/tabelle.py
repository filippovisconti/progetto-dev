"""Formattazione e scrittura delle tabelle Markdown della valutazione."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.admin.formattazione import formatta_metrica, formatta_probabilita

from .caricamento import _base
from .compatibilita import scegli_vincitore
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE
from .grafici import NOME_FILE_CONFRONTO, _serie_metriche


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


def _livello_ic(config: dict[str, str]) -> str:
    """Livello percentuale dell'IC, derivato da BOOTSTRAP_ALPHA."""
    return f"{100.0 * (1.0 - float(config['BOOTSTRAP_ALPHA'])):.0f}%"


def _formatta_ic(inf: Any, sup: Any) -> str:
    """Intervallo [inf–sup] a due decimali, oppure «—» se non definito."""
    if inf is None or sup is None:
        return "—"
    return f"[{formatta_metrica(float(inf))}–{formatta_metrica(float(sup))}]"


def _cella_falsi_incidenti(metriche: dict[str, Any]) -> str:
    """Tasso, IC, lettura umana e conteggio assoluto dei falsi incidenti."""
    ic = _formatta_ic(
        metriche.get("falsi_incidenti_ora_ic_inf"),
        metriche.get("falsi_incidenti_ora_ic_sup"),
    )
    conteggio = f"{metriche['incidenti_falsi']}/{metriche['incidenti']}"
    return f"{_leggi_falsi_incidenti(metriche)} {ic} ({conteggio} incidenti)"


def _cella_recall(metriche: dict[str, Any]) -> str:
    """Recall, IC esatto e conteggio mancati/totale."""
    ic = _formatta_ic(
        metriche.get("recall_episodio_ic_inf"),
        metriche.get("recall_episodio_ic_sup"),
    )
    return (
        f"{formatta_metrica(float(metriche['recall_episodio']))} {ic} "
        f"({metriche['episodi_non_rilevati']}/{metriche['episodi_totali']} mancati)"
    )


def _cella_ritardi(metriche: dict[str, Any]) -> str:
    """Media, mediana e p95 del ritardo sui soli episodi rilevati."""
    return " / ".join(
        formatta_metrica(float(metriche.get(campo, 0.0)))
        for campo in ("ritardo_medio", "ritardo_mediano", "ritardo_p95")
    )


def _conteggi_episodi(
    metriche: dict[str, Any], campo: str
) -> dict[str, dict[str, int]]:
    """Rilevati/totali per valore di `campo` (es. categoria OWASP)."""
    conteggi: dict[str, dict[str, int]] = {}
    for episodio in metriche.get("episodi_valutati", []):
        chiave = str(episodio.get(campo, ""))
        voce = conteggi.setdefault(chiave, {"rilevati": 0, "totali": 0})
        voce["totali"] += 1
        if episodio.get("rilevato"):
            voce["rilevati"] += 1
    return conteggi


def _cella_episodi_con_ic(
    recall: float,
    ic: dict[str, Any] | None,
    conteggio: dict[str, int] | None,
) -> str:
    """Recall con IC esatto e, se disponibile, conteggio rilevati/totali."""
    parti = [formatta_metrica(float(recall))]
    if ic is not None:
        parti.append(_formatta_ic(ic.get("inf"), ic.get("sup")))
    if conteggio is not None:
        parti.append(f"({conteggio['rilevati']}/{conteggio['totali']})")
    return " ".join(parti)


def _cella_challenge_categoria(
    metriche: dict[str, Any] | None, categoria: str
) -> str:
    """Recall di una categoria challenge con IC esatto e conteggio."""
    if metriche is None:
        return _cella_episodi_con_ic(0.0, None, None)
    ic = metriche.get("recall_categoria_ic", {}).get(categoria)
    conteggi = _conteggi_episodi(metriche, "categoria_owasp")
    return _cella_episodi_con_ic(
        float(metriche["recall_categoria"].get(categoria, 0.0)),
        ic,
        conteggi.get(categoria),
    )


def _cella_challenge_totale(metriche: dict[str, Any] | None) -> str:
    """Recall complessivo delle challenge con IC esatto e conteggio."""
    if metriche is None:
        return _cella_episodi_con_ic(0.0, None, None)
    ic = {
        "inf": metriche.get("recall_episodio_ic_inf"),
        "sup": metriche.get("recall_episodio_ic_sup"),
    }
    conteggio = {
        "rilevati": int(metriche["episodi_totali"])
        - int(metriche["episodi_non_rilevati"]),
        "totali": int(metriche["episodi_totali"]),
    }
    return _cella_episodi_con_ic(
        float(metriche["recall_episodio"]), ic, conteggio
    )


def _righe_discussione(risultati: dict[str, Any]) -> list[str]:
    """Punti di discussione generati dai numeri, senza costanti di risultato."""
    metriche = risultati.get("metriche_test", {})
    righe = [
        (
            "Il recall complessivo è una micro-media: somma gli episodi rilevati e li "
            "divide per il totale su tutte le run, pesando ogni episodio allo stesso modo. "
            "I componenti a finestra (progressione, rate, enumerazione) emettono un solo "
            "allarme per finestra/IP e coprono l'episodio per sovrapposizione temporale; "
            "il payload resta per richiesta e si confronta con il request_id."
        )
    ]
    punti_soglie: list[str] = []
    zeri: list[str] = []
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        punto = (
            risultati.get("rilevatori", {}).get(nome, {}).get("punto_operativo", {})
        )
        if "soglie" in punto:
            punti_soglie.append(f"{nome}: {_formatta_soglie(punto)}")
            for componente, valore in sorted(punto["soglie"].items()):
                if float(valore) == 0.0:
                    zeri.append(f"{componente}={formatta_metrica(float(valore))}")
        elif "soglia" in punto:
            punti_soglie.append(f"{nome}: soglia={_formatta_soglie(punto)}")
            if float(punto["soglia"]) == 0.0:
                zeri.append(f"{nome}={formatta_metrica(float(punto['soglia']))}")
    if punti_soglie:
        righe.append(
            "Soglie adottate (calibrate su validazione): "
            + "; ".join(punti_soglie)
            + ". Per 03_hybrid payload è il punteggio di 02_char_distribution, "
            "progressione i secondi in ingresso, rate il punteggio di tasso ed "
            "enumerazione il punteggio di enumerazione; i valori osservati sono "
            "confrontati con il valore normale o la soglia nella spiegazione."
        )
    if zeri:
        righe.append(
            "Le soglie pari a zero ("
            + ", ".join(zeri)
            + ") fanno scattare l'allarme al primo valore strettamente positivo."
        )
    hybrid = metriche.get("03_hybrid")
    if not hybrid:
        return righe
    conteggi_famiglia = _conteggi_episodi(hybrid, "famiglia")
    famiglie_con_mancati = sorted(
        (
            (famiglia, voce["totali"] - voce["rilevati"], voce["totali"])
            for famiglia, voce in conteggi_famiglia.items()
            if voce["totali"] > voce["rilevati"]
        ),
        key=lambda voce: (-voce[1], voce[0]),
    )
    totale_mancati = sum(man for _, man, _ in famiglie_con_mancati)
    totale_episodi = sum(voce["totali"] for voce in conteggi_famiglia.values())
    if not famiglie_con_mancati:
        righe.append(f"Mancati di 03_hybrid: nessuno su {totale_episodi} episodi.")
    else:
        dettaglio = ", ".join(
            f"{famiglia} ({man}/{tot})" for famiglia, man, tot in famiglie_con_mancati
        )
        if len(famiglie_con_mancati) == 1:
            testo = (
                f"Mancati di 03_hybrid: {totale_mancati} su {totale_episodi}, "
                f"tutti nella famiglia {dettaglio}."
            )
        else:
            testo = (
                f"Mancati di 03_hybrid: {totale_mancati} su {totale_episodi}, "
                f"concentrati in {dettaglio}."
            )
        righe.append(testo)
    tier = hybrid.get("recall_tier", {})
    presenti = [nome for nome in ORDINE_DIFFICOLTA if nome in tier]
    if presenti:
        valori = ", ".join(
            f"{nome} {formatta_metrica(float(tier[nome]))}" for nome in presenti
        )
        peggiore = min(
            presenti,
            key=lambda nome: (float(tier[nome]), ORDINE_DIFFICOLTA.index(nome)),
        )
        righe.append(
            f"03_hybrid per difficoltà: {valori}; il livello più debole è {peggiore}."
        )
    return righe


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
        f"`{nome}={'ok' if esito else 'fuori'}`"
        for nome, esito in sorted(budget["per_rilevatore"].items())
    )
    righe.append(
        f"| falsi incidenti/ora (compatibile con il budget) | {dettaglio} | "
        f"<= {formatta_metrica(float(budget['soglia']))} | "
        f"{formatta_metrica(bool(budget['esito']))} |"
    )
    return righe


def _righe_bootstrap(bootstrap: dict[str, Any]) -> list[str]:
    righe = [
        "| modalità | delta | IC inf | IC sup | p-value | episodi | cluster (n) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for modalita in ("hard", "macro"):
        voce = bootstrap[modalita]
        righe.append(
            f"| {modalita} | {formatta_metrica(float(voce['delta']))} | "
            f"{formatta_metrica(float(voce['ic_inf']))} | "
            f"{formatta_metrica(float(voce['ic_sup']))} | "
            f"{formatta_probabilita(float(voce['p_value']))} | {voce['n_episodi']} | "
            f"{voce.get('cluster', '—')} ({voce.get('n_cluster', '—')}) |"
        )
    return righe


def _escape_latex(testo: str) -> str:
    """Esegue i caratteri speciali LaTeX in celle e didascalie testuali."""
    sostituzioni = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(sostituzioni.get(carattere, carattere) for carattere in testo)


def _cella_latex(testo: str) -> str:
    """Converte gli apici inversi Markdown in monospace LaTeX e protegge i simboli."""
    parti = testo.split("`")
    if len(parti) % 2 == 0:
        return _escape_latex(testo)
    return "".join(
        rf"\texttt{{{_escape_latex(parte)}}}"
        if indice % 2
        else _escape_latex(parte)
        for indice, parte in enumerate(parti)
    )


def _tabella_latex(
    intestazioni: list[str],
    righe: list[list[str]],
    didascalia: str,
    colonne: str | None = None,
) -> list[str]:
    """Tabella LaTeX con didascalia; `tabulary` calcola le larghezze."""
    if colonne is None:
        colonne = "@{}l" + "L" * (len(intestazioni) - 1) + "@{}"
    uscita = [
        "```{=latex}",
        r"\par\smallskip",
        r"\noindent",
        rf"\captionof{{table}}{{{_cella_latex(didascalia)}}}",
        r"\par\smallskip",
        rf"\begin{{tabulary}}{{\linewidth}}{{{colonne}}}",
        r"\toprule",
        (
            " & ".join(rf"\textbf{{{_cella_latex(cella)}}}" for cella in intestazioni)
            + r" \\"
        ),
        r"\midrule",
    ]
    for riga in righe:
        uscita.append(" & ".join(_cella_latex(cella) for cella in riga) + r" \\")
    uscita.extend(
        [r"\bottomrule", r"\end{tabulary}", r"\par\smallskip", "```"]
    )
    return uscita


def scrivi_tabelle_valutazione(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> tuple[Path, Path]:
    """Scrive le tabelle di rilevamento e precisione da dati reali."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "tabella_valutazione.md"
    livello = _livello_ic(config)
    intestazioni_rilevamento = [
        "rilevatore",
        "soglie adottate",
        "ore esposte",
        f"falsi incidenti/ora [IC {livello}]",
        "falsi incidenti/ora val",
        "compatibile con il budget",
        f"recall episodi (mancati/totale) [IC {livello}]",
        "ritardo (s) media/mediana/p95",
    ]
    intestazioni_precisione = [
        "rilevatore",
        "precision incidenti",
        "precision allarmi",
        "falsi allarmi/1000 richieste normali",
        f"falsi allarmi/ora [IC {livello}]",
    ]
    righe_rilevamento: list[list[str]] = []
    righe_precisione: list[list[str]] = []
    budget = float(config["MAX_FALSE_INCIDENTS_PER_HOUR"])
    for indice, (nome, _modulo, _) in enumerate(RILEVATORI_MATRICE, start=1):
        metriche = risultati["metriche_test"][nome]
        punto = risultati["rilevatori"][nome]["punto_operativo"]
        tipo_visualizzato = (
            "calibrato su validazione"
            if punto["tipo"] == "calibrato_su_val"
            else punto["tipo"]
        )
        if "soglie" in punto:
            descrizione = f"{tipo_visualizzato} `soglie=({_formatta_soglie(punto)})`"
        else:
            descrizione = f"{tipo_visualizzato} `soglia={_formatta_soglie(punto)}`"
        if punto["tipo"] == "regola_fissa":
            descrizione = (
                f"regola fissa `soglia={formatta_metrica(float(punto['soglia']))}`"
                f" ({punto['motivo']})"
            )
        righe_rilevamento.append(
            [
                str(indice),
                descrizione,
                formatta_metrica(float(metriche["ore"])),
                _cella_falsi_incidenti(metriche),
                formatta_metrica(float(punto["falsi_incidenti_ora_val"])),
                formatta_metrica(bool(metriche["falsi_incidenti_ora"] <= budget)),
                _cella_recall(metriche),
                _cella_ritardi(metriche),
            ]
        )
        allarmi = int(metriche["allarmi"])
        falsi_allarmi = int(metriche["allarmi_falsi"])
        normali = int(metriche["richieste_normali"])
        per_mille = formatta_metrica(
            float(metriche["falsi_allarmi_per_1000_richieste_normali"])
        )
        ic_falsi_allarmi = _formatta_ic(
            metriche.get("falsi_allarmi_ora_ic_inf"),
            metriche.get("falsi_allarmi_ora_ic_sup"),
        )
        ic_precision_incidenti = _formatta_ic(
            metriche.get("precision_incidenti_ic_inf"),
            metriche.get("precision_incidenti_ic_sup"),
        )
        righe_precisione.append(
            [
                str(indice),
                (
                    f"{formatta_metrica(float(metriche['precision_incidenti']))} "
                    f"{ic_precision_incidenti} "
                    f"({metriche['incidenti_veri']}/{metriche['incidenti']})"
                ),
                (
                    f"{formatta_metrica(float(metriche['precision_allarmi']))} "
                    f"({allarmi - falsi_allarmi}/{allarmi})"
                ),
                f"{per_mille} ({falsi_allarmi}/{normali})",
                (
                    f"{formatta_metrica(float(metriche['falsi_allarmi_ora']))} "
                    f"{ic_falsi_allarmi} (n={falsi_allarmi})"
                ),
            ]
        )
    legenda = ", ".join(
        f"{indice} = `{nome}`"
        for indice, (nome, _modulo, _) in enumerate(RILEVATORI_MATRICE, start=1)
    )
    righe_uscita: list[str] = []
    colonne_rilevamento = (
        r"@{}l>{\raggedright\arraybackslash}p{0.28\linewidth}"
        + "L" * (len(intestazioni_rilevamento) - 2)
        + "@{}"
    )
    righe_uscita.extend(
        _tabella_latex(
            intestazioni_rilevamento,
            righe_rilevamento,
            "Rilevamento degli attacchi con le soglie adottate.",
            colonne_rilevamento,
        )
    )
    nota_metodo = (
        f"IC {livello} esatto (Clopper-Pearson per il recall, Poisson per i tassi); "
        "il recall è una micro-media sugli episodi. Per 03_hybrid le soglie sono per "
        "componente: payload = punteggio di 02_char_distribution, progressione = "
        "secondi in ingresso, rate = punteggio di tasso, enumerazione = punteggio di "
        "enumerazione. Tra parentesi i conteggi assoluti."
    )
    righe_uscita.extend(
        [
            "",
            f"Rilevatori: {legenda}.",
            nota_metodo,
            "",
            "```{=latex}",
            r"\par\medskip",
            "```",
        ]
    )
    percorso.write_text("\n".join(righe_uscita) + "\n", encoding="utf-8")
    percorso_precisione = cartella / "tabella_precisione.md"
    righe_precisione_uscita = _tabella_latex(
        intestazioni_precisione,
        righe_precisione,
        "Precisione e falsi allarmi dei tre rilevatori sul test.",
    )
    percorso_precisione.write_text(
        "\n".join(righe_precisione_uscita) + "\n", encoding="utf-8"
    )
    return percorso, percorso_precisione


def scrivi_criteri_accettazione(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/criteri_accettazione.md`."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "criteri_accettazione.md"
    righe: list[str] = ["```{=latex}", r"\smallskip", "```", ""]
    righe.extend(_righe_criteri(risultati["criteri"]))
    righe.extend(
        [
            "",
            "Table: Criteri di accettazione e relativo esito.",
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def scrivi_bootstrap_appaiato(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/bootstrap_appaiato.md`."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "bootstrap_appaiato.md"
    righe: list[str] = ["```{=latex}", r"\smallskip", "```", ""]
    righe.extend(_righe_bootstrap(risultati["bootstrap"]))
    righe.extend(
        [
            "",
            "Table: Verifica con bootstrap appaiato a cluster per run.",
            "",
            "```{=latex}",
            r"\smallskip",
            "```",
            "",
        ]
    )
    righe.append(
        f"Seed `bootstrap={config['SEED_BOOTSTRAP']}`, "
        f"`resample={config['BOOTSTRAP_RESAMPLES']}`, "
        f"`alpha={formatta_probabilita(float(config['BOOTSTRAP_ALPHA']))}`."
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def _didascalia_figura(risultati: dict[str, Any]) -> str:
    """Alt-text della figura coerente con i rilevatori effettivamente disegnati."""
    metriche_baseline = (risultati.get("baseline") or {}).get("metriche_test")
    _, nomi = _serie_metriche(risultati, metriche_baseline)
    elenco = (
        f"{', '.join(nomi[:-1])} e {nomi[-1]}" if len(nomi) > 1 else nomi[0]
    )
    return (
        "![Confronto con le soglie adottate: in alto i recall per difficoltà dei "
        f"rilevatori {elenco}; in basso i falsi incidenti/ora (totali) con la "
        "linea verticale del budget e i mancati rilevamenti per difficoltà]"
        f"(results/{NOME_FILE_CONFRONTO}){{width=100%}}"
    )


def scrivi_tabelle_confronto(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> tuple[Path, Path, Path, Path]:
    """Scrive le tabelle di confronto e la figura in file separati."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso_difficolta = cartella / "confronto_difficolta.md"
    percorso_famiglie = cartella / "confronto_famiglie.md"
    percorso_challenge = cartella / "confronto_challenge.md"
    percorso_figura = cartella / "confronto_figura.md"
    metriche = risultati["metriche_test"]
    righe = [
        "```{=latex}",
        r"\smallskip",
        "```",
        "",
        "| rilevatore | facile | media | difficile | macro | falsi allarmi/ora |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        tier = metriche[nome]["recall_tier"]
        valori = [float(tier.get(t, 0.0)) for t in ORDINE_DIFFICOLTA if t in tier]
        macro = sum(valori) / len(valori) if valori else 0.0
        righe.append(
            f"| {nome} | "
            + " | ".join(
                formatta_metrica(float(tier.get(t, 0.0))) for t in ORDINE_DIFFICOLTA
            )
            + f" | {formatta_metrica(macro)} | "
            f"{formatta_metrica(float(metriche[nome]['falsi_allarmi_ora']))} |"
        )
    righe.extend(
        [
            "",
            "Table: Confronto 3×3 rilevatore × difficoltà: recall e falsi allarmi/ora.",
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
                    f"IC {livello} esatto (Clopper-Pearson) tra parentesi quadre; "
                    "tra parentesi tonde gli episodi rilevati/totali."
                ),
                "",
                "```{=latex}",
                r"\smallskip",
                "```",
                "",
            ]
        )
    else:
        righe.append("Nessuna run challenge configurata.")
    righe_challenge = righe
    righe = []
    # La colonna secondaria resta distinta dal criterio primario a incidenti.
    risultati_secondari = {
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
    vincitore_secondario = scegli_vincitore(risultati_secondari, config)
    budget_fa = formatta_metrica(float(config["MAX_FA_PER_HOUR"]))
    if vincitore_secondario is None:
        nota_secondaria = (
            f"Nessun rilevatore è compatibile con il budget di falsi allarmi/ora "
            f"({budget_fa})."
        )
    elif metriche[vincitore_secondario]["falsi_allarmi_ora"] <= float(
        config["MAX_FA_PER_HOUR"]
    ):
        nota_secondaria = (
            f"Tra chi è compatibile con il budget di falsi allarmi/ora ({budget_fa}), "
            f"{vincitore_secondario} ha il recall più alto."
        )
    else:
        nota_secondaria = (
            f"Nessun rilevatore è compatibile con il budget di falsi allarmi/ora "
            f"({budget_fa}); {vincitore_secondario} ha il valore più basso."
        )
    righe_difficolta.extend(
        ["", nota_secondaria, ""]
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
        (percorso_figura, righe),
    ):
        percorso.write_text("\n".join(contenuto) + "\n", encoding="utf-8")
    return (
        percorso_difficolta,
        percorso_famiglie,
        percorso_challenge,
        percorso_figura,
    )


def stampa_criteri(risultati: dict[str, Any]) -> None:
    """Stampa i criteri D28 verificati (usato dalla CLI)."""
    for riga in _righe_criteri(risultati["criteri"]):
        print(riga)
    for riga in _righe_bootstrap(risultati["bootstrap"]):
        print(riga)
