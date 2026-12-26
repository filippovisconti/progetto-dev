#!/usr/bin/env python3
"""Spiegazione leggibile degli allarmi (Fase 7).

Il modulo non legge mai i registri attacchi/richieste: riceve `Allarme`, il
testo della richiesta (se disponibile) e i valori normali già calcolati dai
rilevatori. Si limita a presentarli in modo deterministico.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.admin.formattazione import formatta_metrica, formatta_probabilita
from src.esperimento.rilevatori.comuni import Allarme

NOME_FILE_ESEMPI = "allarmi_esempi.md"
N_FALSI_ESEMPI = 2
N_TOP_SCORE = 3
# Chiavi che rappresentano p-value, probabilità o smoothing: 4 decimali o
# «<0.0001», diversamente da metriche e soglie normali a 2 decimali.
_PROBABILITA = {
    "p_rate_grezzo",
    "alfa_smoothing",
}

# Accoppiamento feature osservata -> (chiave in valori_normali, verso).
# È solo metadato di presentazione: i valori arrivano già calcolati dai
# rilevatori, così la spiegazione non duplica la loro logica.
_RIFERIMENTI: dict[str, dict[str, tuple[str, str]]] = {
    "01_base": {
        "lunghezza_uri": ("mediana_lunghezza_uri", "!="),
        "scarto_dalla_mediana": ("mad_effettiva", ">"),
    },
    "02_char_distribution": {
        "n_parametri": ("n_parametri_train", ">"),
        "n_parametri_sconosciuti": ("n_parametri_sconosciuti_max", ">"),
    },
    "progressione": {
        "secondi_in_ingresso": ("soglia", ">"),
        "interni_distinti": ("min_interni", "<"),
    },
    "03_hybrid": {
        "score_payload": ("soglia_payload", ">"),
        "secondi_in_ingresso": ("soglia_progressione", ">"),
        "score_rate": ("soglia_rate", ">"),
        "score_enumerazione": ("soglia_enumerazione", ">"),
        "n_parametri_sconosciuti": ("n_parametri_sconosciuti_max", ">"),
    },
}

_ETICHETTE: dict[str, str] = {
    "lunghezza_uri": "lunghezza della URI",
    "scarto_dalla_mediana": "scarto dalla mediana",
    "mediana_lunghezza_uri": "mediana normale della lunghezza URI",
    "mad_effettiva": "MAD effettiva del train",
    "interni_distinti": "interni distinti",
    "soglia": "soglia normale",
    "min_interni": "minimo interni richiesto",
    "p_rate_grezzo": "p-value grezzo del rate",
    "rate_persistente": "rate persistente",
    "score_payload": "punteggio payload",
    "score_rate": "punteggio rate",
    "score_enumerazione": "punteggio enumerazione",
    "secondi_in_ingresso": "secondi in ingresso",
    "tasso_deviante": "tasso deviante",
    "soglia_payload": "soglia payload",
    "soglia_progressione": "soglia progressione",
    "soglia_rate": "soglia rate",
    "soglia_enumerazione": "soglia enumerazione",
    "template_piu_enumerato": "template più enumerato",
    "valori_distinti_template": "valori distinti sul template",
    "template_sconosciuti": "template mai visti in train",
    "path_esempio": "path d'esempio",
    "n_parametri_sconosciuti": "parametri con nome sconosciuto",
    "n_parametri_sconosciuti_max": "massimo parametri sconosciuti normali",
    "parametri_sconosciuti": "parametri con nome sconosciuto",
    "componente": "componente vincente",
    "carattere_piu_raro": "carattere più raro",
    "parametro_piu_raro": "parametro a maggior contributo",
    "contributo": "contributo del carattere",
}


def _etichetta(chiave: str) -> str:
    return _ETICHETTE.get(chiave, chiave.replace("_", " "))


def formatta_campo(chiave: str, valore: Any) -> str:
    """Formatta un campo con la regola adatta alla sua natura."""
    if isinstance(valore, (list, tuple)):
        return ", ".join(formatta_campo(chiave, voce) for voce in valore) or "nessuno"
    if isinstance(valore, dict):
        return "; ".join(
            f"{nome}={formatta_campo(nome, voce)}"
            for nome, voce in sorted(valore.items())
        )
    if chiave in _PROBABILITA:
        return formatta_probabilita(valore)
    return formatta_metrica(valore)


def _confronta(osservato: Any, riferimento: Any, verso: str) -> bool:
    if verso == "!=":
        try:
            return float(osservato) != float(riferimento)
        except (TypeError, ValueError):
            return str(osservato) != str(riferimento)
    try:
        osservato_num = float(osservato)
        riferimento_num = float(riferimento)
    except (TypeError, ValueError):
        return False
    return osservato_num > riferimento_num if verso == ">" else osservato_num < riferimento_num


def _verbo(osservato: Any, riferimento: Any, verso: str) -> str:
    # Il verso descrive il criterio, non lo stato osservato: nel fallback
    # (nessuna feature anomala) il confronto può non soddisfarlo, quindi nego.
    soddisfatto = _confronta(osservato, riferimento, verso)
    if verso == ">":
        return "supera" if soddisfatto else "non supera"
    if verso == "<":
        return "è inferiore a" if soddisfatto else "non è inferiore a"
    return "differisce da" if soddisfatto else "coincide con"


def _contributi(
    allarme: Allarme,
) -> list[tuple[str, Any, tuple[str, Any, str] | None]]:
    """Feature ordinate con il riferimento normale accoppiato, se esiste."""
    riferimenti = _RIFERIMENTI.get(allarme.tentativo, {})
    voci: list[tuple[str, Any, tuple[str, Any, str] | None]] = []
    for chiave in sorted(allarme.features):
        valore = allarme.features[chiave]
        coppia = riferimenti.get(chiave)
        riferimento = None
        if coppia is not None:
            nome_riferimento, verso = coppia
            if nome_riferimento in allarme.valori_normali:
                riferimento = (
                    nome_riferimento,
                    allarme.valori_normali[nome_riferimento],
                    verso,
                )
        voci.append((chiave, valore, riferimento))
    anomale = [
        voce
        for voce in voci
        if voce[2] is not None and _confronta(voce[1], voce[2][1], voce[2][2])
    ]
    if anomale:
        return anomale
    con_riferimento = [voce for voce in voci if voce[2] is not None]
    return con_riferimento or voci


def _richiesta_predefinita(allarme: Allarme) -> str:
    if allarme.granularita == "finestra":
        if allarme.finestra_start is not None and allarme.finestra_end is not None:
            return (
                f"finestra {allarme.finestra_start.isoformat()} – "
                f"{allarme.finestra_end.isoformat()}"
            )
        return f"finestra dell'IP {allarme.ip}"
    if allarme.request_id:
        return f"request_id {allarme.request_id}"
    return "richiesta senza request_id"


def _frase(
    allarme: Allarme,
    richiesta: str,
    contributi: list[tuple[str, Any, tuple[str, Any, str] | None]],
) -> str:
    if allarme.granularita == "richiesta":
        oggetto = f"la richiesta «{richiesta}»"
    else:
        oggetto = f"la finestra «{richiesta}» dell'IP {allarme.ip}"
    pezzi: list[str] = []
    for chiave, valore, riferimento in contributi:
        if chiave == "componente":
            continue
        etichetta = _etichetta(chiave)
        if riferimento is None:
            pezzi.append(f"{etichetta} vale {formatta_campo(chiave, valore)}")
            continue
        nome_riferimento, valore_riferimento, verso = riferimento
        verbo = _verbo(valore, valore_riferimento, verso)
        pezzi.append(
            f"{etichetta} vale {formatta_campo(chiave, valore)} e {verbo} "
            f"{_etichetta(nome_riferimento)} "
            f"({formatta_campo(nome_riferimento, valore_riferimento)})"
        )
    componente = allarme.features.get("componente")
    if isinstance(componente, str) and componente:
        pezzi.append(
            f"il componente dominante è {formatta_campo('componente', componente)}"
        )
    carattere = allarme.features.get("carattere_piu_raro")
    parametro = allarme.features.get("parametro_piu_raro")
    contributo = allarme.features.get("contributo")
    if allarme.tentativo == "02_char_distribution" and isinstance(carattere, str) and carattere:
        pezzi.append(
            f"il carattere «{carattere}» del parametro {parametro} è il più raro "
            f"(contributo {formatta_campo('contributo', contributo)})"
        )
    nomi_nuovi = allarme.features.get("parametri_sconosciuti")
    if isinstance(nomi_nuovi, list) and nomi_nuovi:
        pezzi.append(
            "i parametri con nome mai visto in train sono "
            + ", ".join(str(nome) for nome in nomi_nuovi)
        )
    if allarme.features.get("componente") == "enumerazione":
        template = allarme.features.get("template_piu_enumerato")
        if isinstance(template, str) and template:
            pezzi.append(
                f"il template «{template}» ha "
                f"{formatta_campo('valori_distinti_template', allarme.features.get('valori_distinti_template'))} "
                f"valori distinti e "
                f"{formatta_campo('template_sconosciuti', allarme.features.get('template_sconosciuti'))} "
                f"template nuovi (es. {allarme.features.get('path_esempio')})"
            )
    if not pezzi:
        pezzi.append("non sono registrate feature da confrontare")
    punteggio = f"punteggio {formatta_metrica(allarme.score)}"
    soglia = allarme.valori_normali.get("soglia")
    if soglia is not None:
        punteggio += f" rispetto alla soglia {formatta_metrica(soglia)}"
    return (
        f"Il rilevatore {allarme.tentativo} ha segnalato {oggetto} perché "
        + "; ".join(pezzi)
        + f"; {punteggio}."
    )


def spiega_allarme(
    allarme: Allarme,
    richiesta: str | None = None,
) -> dict[str, str]:
    """Campi leggibili di un singolo allarme, pronti per il file di esempi."""
    contributi = _contributi(allarme)
    testo_richiesta = richiesta or _richiesta_predefinita(allarme)
    voci_feature = [
        f"{chiave}={formatta_campo(chiave, valore)}"
        for chiave, valore, _ in contributi
    ]
    if allarme.features.get("componente") == "enumerazione":
        for chiave in (
            "template_piu_enumerato",
            "valori_distinti_template",
            "template_sconosciuti",
            "path_esempio",
        ):
            if chiave in allarme.features:
                voci_feature.append(
                    f"{chiave}={formatta_campo(chiave, allarme.features[chiave])}"
                )
    componente = allarme.features.get("componente")
    if (
        isinstance(componente, str)
        and componente
        and all(chiave != "componente" for chiave, _, _ in contributi)
    ):
        voci_feature.append(f"componente={formatta_campo('componente', componente)}")
    feature_testo = "; ".join(voci_feature) or "nessuna"
    riferimenti_testo = (
        "; ".join(
            f"{chiave}={formatta_campo(chiave, valore)}"
            for chiave, valore in sorted(allarme.valori_normali.items())
        )
        or "nessuno"
    )
    soglia = allarme.valori_normali.get("soglia")
    punteggio = formatta_metrica(allarme.score)
    if soglia is not None:
        punteggio += f" (soglia {formatta_metrica(soglia)})"
    return {
        "timestamp_utc": allarme.timestamp_utc.isoformat(),
        "ip": allarme.ip,
        "richiesta": testo_richiesta,
        "feature": feature_testo,
        "riferimento_normale": riferimenti_testo,
        "punteggio": punteggio,
        "frase": _frase(allarme, testo_richiesta, contributi),
    }


def _chiave_allarme(allarme: Allarme) -> tuple[Any, ...]:
    return (
        allarme.timestamp_utc,
        allarme.ip,
        allarme.tentativo,
        allarme.request_id,
        allarme.score,
        allarme.granularita,
    )


def ordina_allarmi(allarmi: list[Allarme]) -> list[Allarme]:
    """Ordine deterministico e stabile indipendente dall'ordine di input."""
    return sorted(allarmi, key=_chiave_allarme)


def _chiave_esempio(esempio: dict[str, Any]) -> tuple[Any, ...]:
    allarme: Allarme = esempio["allarme"]
    return (
        *_chiave_allarme(allarme),
        str(esempio.get("rilevatore", "")),
        str(esempio.get("run", "")),
    )


def seleziona_esempi(
    esempi: list[dict[str, Any]],
    tipi_attacco: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Un allarme per tipo attacco, i primi due falsi allarmi, tipi senza allarmi."""
    ordinati = sorted(esempi, key=_chiave_esempio)
    per_tipo: dict[str, dict[str, Any]] = {}
    falsi: list[dict[str, Any]] = []
    for esempio in ordinati:
        if esempio.get("attacco"):
            tipo = str(esempio.get("tipo") or "non classificato")
            per_tipo.setdefault(tipo, esempio)
        elif len(falsi) < N_FALSI_ESEMPI:
            falsi.append(esempio)
    attacchi = [per_tipo[tipo] for tipo in sorted(per_tipo)]
    mancanti = sorted(set(tipi_attacco) - set(per_tipo))
    return attacchi, falsi, mancanti


def seleziona_top_score(
    esempi: list[dict[str, Any]],
    k: int = N_TOP_SCORE,
) -> list[dict[str, Any]]:
    """I k esempi con punteggio più alto, spareggio con la chiave deterministica."""
    if k <= 0:
        return []
    return sorted(
        esempi,
        key=lambda esempio: (
            -float(esempio["allarme"].score),
            _chiave_esempio(esempio),
        ),
    )[:k]


def _blocco(titolo: str, esempio: dict[str, Any]) -> list[str]:
    allarme: Allarme = esempio["allarme"]
    campi = spiega_allarme(allarme, str(esempio.get("richiesta", "")) or None)
    return [
        f"### {titolo}",
        "",
        f"- **Rilevatore:** `{esempio.get('rilevatore', allarme.tentativo)}`",
        f"- **Run:** `{esempio.get('run', '')}`",
        f"- **Timestamp UTC:** {campi['timestamp_utc']}",
        f"- **IP:** {campi['ip']}",
        f"- **Richiesta:** {campi['richiesta']}",
        f"- **Punteggio:** {campi['punteggio']}",
        f"- **Feature che hanno contribuito:** {campi['feature']}",
        f"- **Valori normali di riferimento (percentile/soglia):** {campi['riferimento_normale']}",
        f"- **Spiegazione:** {campi['frase']}",
        "",
    ]


def scrivi_esempi_allarmi(
    percorso: Path,
    esempi: list[dict[str, Any]],
    tipi_attacco: list[str],
) -> Path:
    """Scrive il file Markdown degli esempi di allarmi spiegati."""
    attacchi, falsi, mancanti = seleziona_esempi(esempi, tipi_attacco)
    righe = [
        "# Esempi di allarmi spiegati (Fase 7)",
        "",
        "Generato da `src/esperimento/spiegazione.py` a partire dagli esiti reali della valutazione.",
        ("Ogni voce riporta timestamp, IP, richiesta, feature che hanno contribuito, "
        "confronto con i valori normali e una frase di spiegazione."),
        "",
        "## Allarmi per tipo di attacco",
        "",
    ]
    if attacchi:
        for esempio in attacchi:
            tipo = str(esempio.get("tipo") or "non classificato")
            righe.extend(
                _blocco(f"Tipo `{tipo}`", esempio)
            )
    else:
        righe.extend(["Nessun allarme classificato come attacco nei test.", ""])

    righe.extend([f"## Allarmi con punteggio più alto (top {N_TOP_SCORE})", ""])
    top_score = seleziona_top_score(esempi)
    if top_score:
        for esempio in top_score:
            allarme: Allarme = esempio["allarme"]
            campi = spiega_allarme(allarme, str(esempio.get("richiesta", "")) or None)
            componente = allarme.features.get("componente")
            if isinstance(componente, str) and componente:
                dominante = formatta_campo("componente", componente)
            else:
                dominante = "non applicabile (rilevatore non composito)"
            righe.append(
                f"- **Rilevatore:** `{esempio.get('rilevatore', allarme.tentativo)}`; "
                f"**Richiesta/finestra:** {campi['richiesta']}; "
                f"**Punteggio:** {campi['punteggio']}; "
                f"**Componente dominante:** {dominante}."
            )
        righe.append("")
    else:
        righe.extend(["Nessun allarme disponibile.", ""])

    righe.extend(["## Falsi allarmi", ""])
    if falsi:
        for esempio in falsi:
            righe.extend(_blocco("Falso allarme", esempio))
        if len(falsi) < N_FALSI_ESEMPI:
            righe.append(
                f"Trovati {len(falsi)} falsi allarmi su {N_FALSI_ESEMPI} richiesti."
            )
            righe.append("")
    else:
        righe.extend(["Nessun falso allarme nei test.", ""])

    righe.extend(["## Tipi di attacco senza allarmi", ""])
    if not tipi_attacco:
        righe.extend(["Nessun tipo di attacco dichiarato nei test.", ""])
    elif mancanti:
        for tipo in mancanti:
            righe.append(f"- `{tipo}`: nessun allarme nei test.")
        righe.append("")
    else:
        righe.append("Tutti i tipi di attacco presenti nei test hanno almeno un allarme.")
        righe.append("")

    percorso.parent.mkdir(parents=True, exist_ok=True)
    percorso.write_text("\n".join(righe), encoding="utf-8")
    return percorso
