"""Scrittura degli esempi di allarmi per la relazione (`allarmi_esempi.md`)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.esperimento.formattazione import _LATEX_SPECIALI, _escape_latex
from src.esperimento.rilevatori.comuni import Allarme, ordina_eventi
from src.esperimento.rilevatori.spiegazione import (
    _chiave_allarme,
    formatta_campo,
    spiega_allarme,
)

from .caricamento import (
    ContestoRun,
    _base,
    _richieste_per_episodio,
)
from .incidenti import _allarme_copre_episodio

NOME_FILE_ESEMPI = "allarmi_esempi.md"
N_FALSI_ESEMPI = 3
N_ESEMPI_ATTACCO = 10


def _testo_richiesta_evento(evento: dict[str, Any]) -> str:
    metodo = str(evento.get("method", "")).strip()
    uri = str(evento.get("raw_uri") or evento.get("path") or "").strip()
    testo = f"{metodo} {uri}".strip()
    return testo or str(evento.get("request_id", "richiesta sconosciuta"))


def _testo_richiesta_allarme(
    allarme: Allarme,
    eventi_per_id: dict[str, dict[str, Any]],
    eventi_per_ip: dict[str, list[dict[str, Any]]],
) -> str:
    if allarme.granularita == "richiesta":
        evento = eventi_per_id.get(allarme.request_id)
        if evento is not None:
            return _testo_richiesta_evento(evento)
        return f"request_id {allarme.request_id}" if allarme.request_id else "richiesta sconosciuta"
    eventi = eventi_per_ip.get(allarme.ip, [])
    if allarme.finestra_start is not None and allarme.finestra_end is not None:
        eventi = [
            evento
            for evento in eventi
            if allarme.finestra_start <= evento["timestamp_utc"] <= allarme.finestra_end
        ]
    distinte: list[str] = []
    for evento in eventi:
        testo = _testo_richiesta_evento(evento)
        if testo not in distinte:
            distinte.append(testo)
    if not distinte:
        return f"finestra dell'IP {allarme.ip} senza richieste nel log"
    prime = ", ".join(distinte[:3])
    if len(distinte) > 3:
        prime += f" (e altre {len(distinte) - 3} richieste distinte)"
    return f"{prime} — {len(eventi)} richieste nella finestra"


def genera_esempi_allarmi(
    risultati: dict[str, Any],
    test_contexts: list[ContestoRun],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Genera `results/allarmi_esempi.md` dagli allarmi e dagli episodi reali."""
    base = _base(root)
    rilevatori = risultati.get("rilevatori", {})
    esempi: list[dict[str, Any]] = []
    nomi = sorted(rilevatori)
    for indice, contesto in enumerate(test_contexts):
        eventi = ordina_eventi(contesto.eventi)
        eventi_per_id = {str(evento["request_id"]): evento for evento in eventi}
        eventi_per_ip: dict[str, list[dict[str, Any]]] = {}
        for evento in eventi:
            eventi_per_ip.setdefault(str(evento["ip"]), []).append(evento)
        richieste_per_ep = _richieste_per_episodio(contesto.richieste)
        episodi_ordinati = sorted(
            contesto.episodi, key=lambda episodio: str(episodio["id_episodio"])
        )
        for nome in nomi:
            allarmi_per_run = rilevatori[nome].get("allarmi_test", [])
            if indice >= len(allarmi_per_run):
                continue
            for allarme in allarmi_per_run[indice]:
                coprenti = [
                    episodio
                    for episodio in episodi_ordinati
                    if _allarme_copre_episodio(
                        allarme,
                        episodio,
                        richieste_per_ep.get(str(episodio["id_episodio"])),
                    )
                ]
                if coprenti:
                    tipo = str(
                        coprenti[0].get("tipo_attacco")
                        or coprenti[0].get("famiglia")
                        or "non classificato"
                    )
                    attacco = True
                else:
                    tipo = ""
                    attacco = False
                esempi.append(
                    {
                        "allarme": allarme,
                        "richiesta": _testo_richiesta_allarme(
                            allarme, eventi_per_id, eventi_per_ip
                        ),
                        "attacco": attacco,
                        "tipo": tipo,
                        "run": contesto.run,
                        "rilevatore": nome,
                    }
                )
    percorso = base / config["RESULTS_DIR"] / NOME_FILE_ESEMPI
    return scrivi_esempi_allarmi(percorso, esempi)


def _chiave_esempio(esempio: dict[str, Any]) -> tuple[Any, ...]:
    allarme: Allarme = esempio["allarme"]
    return (
        *_chiave_allarme(allarme),
        str(esempio.get("rilevatore", "")),
        str(esempio.get("run", "")),
    )


def seleziona_esempi(
    esempi: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Un allarme per tipo (al massimo N_ESEMPI_ATTACCO) e i primi falsi allarmi."""
    ordinati = sorted(esempi, key=_chiave_esempio)
    per_tipo: dict[str, dict[str, Any]] = {}
    falsi: list[dict[str, Any]] = []
    for esempio in ordinati:
        if esempio.get("attacco"):
            tipo = str(esempio.get("tipo") or "non classificato")
            per_tipo.setdefault(tipo, esempio)
        elif len(falsi) < N_FALSI_ESEMPI:
            falsi.append(esempio)
    # Primi N_ESEMPI_ATTACCO tipi in ordine alfabetico: scelta deterministica e
    # copertura di tipi diversi invece di ripetere lo stesso tipo.
    tipi = sorted(per_tipo)[:N_ESEMPI_ATTACCO]
    return [per_tipo[tipo] for tipo in tipi], falsi


def _campi_esempio(esempio: dict[str, Any]) -> dict[str, str]:
    allarme: Allarme = esempio["allarme"]
    campi = spiega_allarme(allarme, str(esempio.get("richiesta", "")) or None)
    componente = allarme.features.get("componente")
    if isinstance(componente, str) and componente:
        dominante = formatta_campo("componente", componente)
    else:
        dominante = "non applicabile (rilevatore non composito)"
    return {
        "Rilevatore": str(esempio.get("rilevatore", allarme.tentativo)),
        "Run": str(esempio.get("run", "")),
        "Timestamp UTC": str(campi["timestamp_utc"]),
        "IP": str(campi["ip"]),
        "Richiesta": str(campi["richiesta"]),
        "Componente dominante": dominante,
        "Punteggio": str(campi["punteggio"]),
        "Feature che hanno contribuito": str(campi["feature"]),
        "Valori di riferimento": str(campi["riferimento_normale"]),
        "Spiegazione": str(campi["frase"]),
    }


_CAMPI_COPPIE = frozenset(
    {
        "Feature che hanno contribuito",
        "Valori di riferimento",
    }
)
_CAMPI_PERCORSI = frozenset({"Richiesta", "Spiegazione"})
_PERCORSO_RE = re.compile(r"(?<![\w/])(/[^\s,;«»)]+)")
_CARATTERI_SPEZZABILI = frozenset("/?&=%-_.,;")


def _testo_tt_spezzabile(testo: str) -> str:
    """Testo monospace LaTeX con punti di a capo ammessi nei percorsi lunghi."""
    pezzi: list[str] = []
    for carattere in testo.replace("\r", " ").replace("\n", " "):
        pezzi.append(_LATEX_SPECIALI.get(carattere, carattere))
        if carattere in _CARATTERI_SPEZZABILI:
            pezzi.append(r"\allowbreak{}")
    return r"\texttt{" + "".join(pezzi) + "}"


def _evidenzia_percorsi(testo: str) -> str:
    """Avvolge in monospace i percorsi riconosciuti, proteggendo il resto."""
    pezzi: list[str] = []
    ultimo = 0
    for match in _PERCORSO_RE.finditer(testo):
        pezzi.append(_escape_latex(testo[ultimo : match.start()]))
        pezzi.append(_testo_tt_spezzabile(match.group(0)))
        ultimo = match.end()
    pezzi.append(_escape_latex(testo[ultimo:]))
    return "".join(pezzi)


def _formatta_coppie_latex(testo: str) -> str:
    """Avvolge in monospace ogni coppia chiave=valore separata da «; »."""
    return "; ".join(
        rf"\texttt{{{_escape_latex(parte)}}}" for parte in testo.split("; ")
    )


def _tronca_richiesta(testo: str) -> str:
    """Limita a 140 + [...] + ultimi 5 solo le richieste GET; gli altri metodi restano interi."""
    if not testo.startswith("GET ") or len(testo) <= 150:
        return testo
    return testo[:140] + "[...]" + testo[-5:]


def _tabella_esempio(titolo: str, esempio: dict[str, Any]) -> list[str]:
    campi = _campi_esempio(esempio)

    def etichetta(nome: str) -> str:
        return rf"\textbf{{{_escape_latex(nome)}}}"

    def valore(nome: str) -> str:
        if nome in _CAMPI_COPPIE:
            return _formatta_coppie_latex(campi[nome])
        if nome in _CAMPI_PERCORSI:
            testo = campi[nome]
            if nome == "Richiesta":
                testo = _tronca_richiesta(testo)
            return _evidenzia_percorsi(testo)
        testo = _escape_latex(campi[nome])
        if nome in {"Rilevatore", "Run"}:
            return rf"\texttt{{{testo}}}"
        return testo

    def cella_larga(nome: str) -> str:
        return (
            r"\multicolumn{3}{>{\raggedright\arraybackslash}"
            r"p{\dimexpr 0.59\linewidth+4\tabcolsep\relax}}{" + valore(nome) + "}"
        )

    colonne = (
        r"@{}>{\raggedright\arraybackslash}p{0.14\linewidth} "
        r">{\raggedright\arraybackslash}p{0.17\linewidth} "
        r">{\raggedright\arraybackslash}p{0.25\linewidth} "
        r">{\raggedright\arraybackslash}p{0.17\linewidth} "
        r">{\raggedright\arraybackslash}p{0.17\linewidth}@{}"
    )
    return [
        "```{=latex}",
        r"\needspace{0.47\textheight}",
        "```",
        "",
        f"### {titolo} {{-}}",
        "",
        "```{=latex}",
        r"\noindent\begingroup\small\renewcommand{\arraystretch}{1.2}%",
        rf"\begin{{tabular}}{{{colonne}}}",
        r"\hline",
        (
            r"\multirow{2}{*}{\textbf{Identità}} & "
            f"{etichetta('Rilevatore')} & {valore('Rilevatore')} & "
            f"{etichetta('Run')} & {valore('Run')} \\\\"
        ),
        r"\cline{2-5}",
        (
            f" & {etichetta('Timestamp UTC')} & {valore('Timestamp UTC')} & "
            f"{etichetta('IP')} & {valore('IP')} \\\\"
        ),
        r"\hline",
        (
            r"\multirow{3}{*}{\textbf{Segnalazione}} & "
            f"{etichetta('Richiesta')} & {cella_larga('Richiesta')} \\\\"
        ),
        r"\cline{2-5}",
        (
            f" & {etichetta('Componente dominante')} & "
            f"{cella_larga('Componente dominante')} \\\\"
        ),
        r"\cline{2-5}",
        f" & {etichetta('Punteggio')} & {cella_larga('Punteggio')} \\\\",
        r"\hline",
        (
            r"\multirow{3}{*}{\textbf{Motivazione}} & "
            f"{etichetta('Feature che hanno contribuito')} & "
            f"{cella_larga('Feature che hanno contribuito')} \\\\"
        ),
        r"\cline{2-5}",
        (
            f" & {etichetta('Valori di riferimento')} & "
            f"{cella_larga('Valori di riferimento')} \\\\"
        ),
        r"\cline{2-5}",
        f" & {etichetta('Spiegazione')} & {cella_larga('Spiegazione')} \\\\",
        r"\hline",
        r"\end{tabular}",
        r"\endgroup\par",
        "```",
        "",
    ]


def scrivi_esempi_allarmi(
    percorso: Path,
    esempi: list[dict[str, Any]],
) -> Path:
    """Scrive il file Markdown degli esempi di allarmi spiegati."""
    attacchi, falsi = seleziona_esempi(esempi)
    righe = [
        "```{=latex}",
        r"\begingroup\small",
        "```",
        "",
        "## Esempi di allarmi con spiegazione {-}",
        "",
        "Generato da `src/esperimento/spiegazione.py` a partire dagli esiti reali della valutazione.",
        (
            "Gli esempi sono scelti in modo deterministico: si mostra il primo allarme "
            f"di ogni tipo di attacco (al massimo {N_ESEMPI_ATTACCO} tipi, in ordine "
            f"alfabetico) e i primi {N_FALSI_ESEMPI} falsi allarmi in ordine di "
            "rilevamento. La verità di riferimento della run (registro attacchi) serve "
            "solo a classificare e selezionare gli esempi mostrati qui: rilevatori e "
            "spiegatori non leggono quel registro e la spiegazione confronta le feature "
            "dell'allarme con i valori di riferimento normali."
        ),
        (
            "Ogni voce riporta timestamp, IP, richiesta, feature che hanno contribuito, "
            "confronto con i valori normali e una frase di spiegazione."
        ),
        "",
        "**Allarmi per tipo di attacco**",
        "",
    ]
    if attacchi:
        for esempio in attacchi:
            tipo = str(esempio.get("tipo") or "non classificato")
            righe.extend(_tabella_esempio(f"Tipo `{tipo}`", esempio))
    else:
        righe.extend(["Nessun allarme classificato come attacco nei test.", ""])

    righe.extend(["**Falsi allarmi**", ""])
    if falsi:
        for indice, esempio in enumerate(falsi, start=1):
            righe.extend(_tabella_esempio(f"Falso allarme {indice}", esempio))
        if len(falsi) < N_FALSI_ESEMPI:
            righe.append(
                f"Trovati {len(falsi)} falsi allarmi su {N_FALSI_ESEMPI} richiesti."
            )
            righe.append("")
    else:
        righe.extend(["Nessun falso allarme nei test.", ""])

    righe.extend(["```{=latex}", r"\endgroup", "```", ""])
    percorso.parent.mkdir(parents=True, exist_ok=True)
    percorso.write_text("\n".join(righe), encoding="utf-8")
    return percorso
