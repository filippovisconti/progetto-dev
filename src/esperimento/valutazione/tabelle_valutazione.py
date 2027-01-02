"""Formattazione e scrittura delle tabelle Markdown della valutazione."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.esperimento.formattazione import (
    _tabella_latex,
    formatta_metrica,
    formatta_probabilita,
)

from .caricamento import _base
from .dati import ORDINE_DIFFICOLTA, RILEVATORI_MATRICE


def _formatta_soglie(punto: dict[str, Any]) -> str:
    """Soglia singola o elenco ordinato `componente=soglia` per 03_hybrid."""
    if "soglie" in punto:
        return ", ".join(
            f"{nome}={formatta_metrica(float(valore))}"
            for nome, valore in sorted(punto["soglie"].items())
        )
    return formatta_metrica(float(punto["soglia"]))


def _livello_ic(config: dict[str, str]) -> str:
    """Livello percentuale dell'IC, derivato da BOOTSTRAP_ALPHA."""
    return f"{100.0 * (1.0 - float(config['BOOTSTRAP_ALPHA'])):.0f}%"


def _formatta_ic(inf: Any, sup: Any) -> str:
    """Intervallo [inf–sup] a due decimali, oppure «—» se non definito."""
    if inf is None or sup is None:
        return "—"
    return f"[{formatta_metrica(float(inf))}–{formatta_metrica(float(sup))}]"


def _cella_falsi_incidenti(metriche: dict[str, Any]) -> str:
    """Tasso, IC e conteggio assoluto dei falsi incidenti."""
    ic = _formatta_ic(
        metriche.get("falsi_incidenti_ora_ic_inf"),
        metriche.get("falsi_incidenti_ora_ic_sup"),
    )
    conteggio = f"{metriche['incidenti_falsi']}/{metriche['incidenti']}"
    valore = formatta_metrica(float(metriche["falsi_incidenti_ora"]))
    return f"{valore} {ic} ({conteggio} incidenti)"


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
    if int(metriche.get("episodi_rilevati", 0)) == 0:
        # Senza episodi rilevati il ritardo medio non esiste: mostrarlo come
        # 0.00 lo farebbe sembrare un ritardo misurabile.
        return "n.d."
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
            "Il recall complessivo è una micro-media (non una media di medie): somma "
            "gli episodi rilevati e li divide per il totale sugli episodi della matrice "
            "nella run di test, pesando ogni episodio allo stesso modo; i tre livelli "
            "di difficoltà restano riportati separatamente. "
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
            "Soglie adottate (calibrate su cal): "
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


def _righe_bootstrap(bootstrap: dict[str, Any]) -> list[str]:
    """Frase discorsiva con delta, intervallo e dimensione del confronto."""
    voce = bootstrap["hard"]
    delta = formatta_metrica(float(voce["delta"]))
    ic_inf = formatta_metrica(float(voce["ic_inf"]))
    ic_sup = formatta_metrica(float(voce["ic_sup"]))
    cluster = voce.get("cluster", "—")
    n_cluster = voce.get("n_cluster", "—")
    return [
        (
            "Negli episodi difficili il bootstrap appaiato per ciclo stima una "
            f"differenza di recall di {delta}, con intervallo centrale al 95% "
            f"tra {ic_inf} e {ic_sup}, su {voce['n_episodi']} episodi "
            f"raggruppati in {n_cluster} cluster di tipo {cluster}."
        )
    ]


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
        f"falsi incidenti/ora [IC {livello}]",
        "falsi incidenti/ora in calibrazione",
        f"recall episodi (mancati/totale) [IC {livello}]",
        "ritardo episodi rilevati (s) media/mediana/p95",
    ]
    intestazioni_precisione = [
        "rilevatore",
        f"precisione incidenti (veri/totale) [IC {livello}]",
        "precisione allarmi (veri/allarmi)",
        "falsi allarmi/1000 richieste normali (falsi/normali)",
        f"falsi allarmi/ora [IC {livello}] (n=falsi)",
    ]
    righe_rilevamento: list[list[str]] = []
    righe_precisione: list[list[str]] = []
    for nome, _modulo, _ in RILEVATORI_MATRICE:
        metriche = risultati["metriche_test"][nome]
        punto = risultati["rilevatori"][nome]["punto_operativo"]
        if "soglie" in punto:
            descrizione = f"`{_formatta_soglie(punto)}`"
        else:
            descrizione = f"`soglia={_formatta_soglie(punto)}`"
        righe_rilevamento.append(
            [
                nome.split("_", 1)[0],
                descrizione,
                _cella_falsi_incidenti(metriche),
                formatta_metrica(float(punto["falsi_incidenti_ora_cal"])),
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
                nome.split("_", 1)[0],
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
    righe_uscita: list[str] = []
    righe_uscita.extend(
        _tabella_latex(
            intestazioni_rilevamento,
            righe_rilevamento,
            "Rilevamento degli attacchi con le soglie adottate.",
        )
    )
    nota_metodo = (
        "«—» = valore non definito; «n.d.» = non applicabile (nessun episodio "
        "rilevato, quindi il ritardo non è definito). Falsi incidenti/ora: falsi "
        f"incidenti per ora di traffico normale, IC {livello} esatto tra "
        "parentesi quadre e tra parentesi tonde falsi/totale incidenti; la colonna "
        "«in calibrazione» riporta lo stesso tasso misurato sul set di calibrazione. "
        "Recall episodi: micro-media sugli episodi (quota 0–1), IC esatto "
        "e tra parentesi episodi mancati/totale. Ritardo in secondi sui soli episodi "
        "rilevati. Per 03_hybrid le soglie sono per componente: payload = punteggio "
        "di 02_char_distribution, progressione = secondi in ingresso, rate = "
        "punteggio di tasso, enumerazione = punteggio di enumerazione."
    )
    righe_uscita.extend(
        [
            "",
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
        "Precisione e falsi allarmi dei quattro rilevatori sul test.",
    )
    nota_precisione = (
        f"Precisione sugli incidenti = incidenti veri/totale incidenti, con IC "
        f"{livello} esatto; precisione sugli allarmi = allarmi "
        "associati a un incidente vero/totale allarmi. Tra parentesi i conteggi "
        "assoluti. «—» = valore non definito (denominatore nullo)."
    )
    righe_precisione_uscita.extend(["", nota_precisione])
    percorso_precisione.write_text(
        "\n".join(righe_precisione_uscita) + "\n", encoding="utf-8"
    )
    return percorso, percorso_precisione


def scrivi_bootstrap_appaiato(
    risultati: dict[str, Any], config: dict[str, str], root: Path | None = None
) -> Path:
    """Scrive `results/bootstrap_appaiato.md`."""
    base = _base(root)
    cartella = base / config["RESULTS_DIR"]
    cartella.mkdir(parents=True, exist_ok=True)
    percorso = cartella / "bootstrap_appaiato.md"
    righe = list(_righe_bootstrap(risultati["bootstrap"]))
    righe.extend(
        [
            "",
            (
                "Le impostazioni del ricampionamento sono "
                f"seed `bootstrap={config['SEED_BOOTSTRAP']}`, "
                f"`resample={config['BOOTSTRAP_RESAMPLES']}` e "
                f"`alpha={formatta_probabilita(float(config['BOOTSTRAP_ALPHA']))}`."
            ),
        ]
    )
    percorso.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return percorso


def stampa_bootstrap(risultati: dict[str, Any]) -> None:
    """Stampa la frase del bootstrap (usato dalla CLI)."""
    for riga in _righe_bootstrap(risultati["bootstrap"]):
        print(riga)
