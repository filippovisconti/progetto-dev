#!/usr/bin/env python3
"""Spiegazione leggibile degli allarmi (Fase 7).

Il modulo non legge mai i registri attacchi/richieste: riceve `Allarme`, il
testo della richiesta (se disponibile) e i valori normali già calcolati dai
rilevatori. Si limita a presentarli in modo deterministico.
"""

from __future__ import annotations

from typing import Any

from src.esperimento.formattazione import formatta_metrica, formatta_probabilita
from src.esperimento.rilevatori.comuni import Allarme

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
    "parametro_piu_enumerato": "parametro più enumerato",
    "valori_distinti_parametro": "valori distinti sul parametro",
    "id_numerici_distinti": "ID numerici distinti sul template",
    "contributo_id": "contributo ID numerici",
    "contributo_template_sconosciuti": "contributo template sconosciuti",
    "contributo_query": "contributo query",
    "coppie_metodo_sconosciute": "coppie metodo-template sconosciute",
    "metodo_piu_anomalo": "coppia metodo-template più anomala",
    "contributo_metodo": "contributo metodo-template",
    "esiti_sospetti": "esiti 401/403/404 sul template",
    "template_esiti": "template con più esiti sospetti",
    "contributo_esiti": "contributo esiti sospetti in eccesso",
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
    return (
        osservato_num > riferimento_num
        if verso == ">"
        else osservato_num < riferimento_num
    )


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
    contributi: list[tuple[str, Any, tuple[str, Any, str] | None]],
) -> str:
    if allarme.granularita == "richiesta":
        oggetto = "la richiesta"
    else:
        oggetto = f"la finestra dell'IP {allarme.ip}"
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
    if (
        allarme.tentativo == "02_char_distribution"
        and isinstance(carattere, str)
        and carattere
    ):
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
        f"{chiave}={formatta_campo(chiave, valore)}" for chiave, valore, _ in contributi
    ]
    if allarme.features.get("componente") == "enumerazione":
        for chiave in (
            "template_piu_enumerato",
            "valori_distinti_template",
            "id_numerici_distinti",
            "contributo_id",
            "template_sconosciuti",
            "contributo_template_sconosciuti",
            "parametro_piu_enumerato",
            "valori_distinti_parametro",
            "contributo_query",
            "coppie_metodo_sconosciute",
            "metodo_piu_anomalo",
            "contributo_metodo",
            "esiti_sospetti",
            "template_esiti",
            "contributo_esiti",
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
        "frase": _frase(allarme, contributi),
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

