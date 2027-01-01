"""Diagnostica informativa della rappresentatività del traffico normale tra run.

Confronta indicatori descrittivi di `train`, `cal` e `test`: non applica soglie,
non produce gate e non fallisce se le distribuzioni differiscono. Le richieste
d'attacco di `test` sono escluse riusando il contesto della valutazione.
"""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from typing import Any

from src.esperimento.dataset import lista_run, load_config
from src.esperimento.formattazione import formatta_metrica
from src.esperimento.rilevatori.comuni import calibra_soglia

from .caricamento import _base, _ua_episodio, carica_contesto
from .dati import ContestoRun

_TOP = 5
_CLASSI_STATUS = ("1xx", "2xx", "3xx", "4xx", "5xx", "altre")


def eventi_normali(contesto: ContestoRun) -> list[dict[str, Any]]:
    """Esclude le richieste d'attacco riconosciute da episodi/UA del contesto."""
    ua_attacco = {_ua_episodio(contesto.run, ep) for ep in contesto.episodi}
    id_attacco = {
        r.request_id for r in contesto.richieste if r.request_id is not None
    }
    if not ua_attacco and not id_attacco:
        return list(contesto.eventi)
    return [
        evento
        for evento in contesto.eventi
        if str(evento.get("user_agent", "")) not in ua_attacco
        and str(evento.get("request_id", "")) not in id_attacco
    ]


def _percentile(valori: list[float], percentile: float) -> float | None:
    return calibra_soglia(valori, percentile) if valori else None


def _statistiche_finestre(
    eventi: list[dict[str, Any]], finestra_sec: int
) -> dict[str, Any]:
    """Rate per IP su finestre da `finestra_sec` tra primo e ultimo evento.

    La griglia parte dal primo evento normale: è una funzione pura del contenuto
    e le finestre vuote ai bordi di ogni IP pesano nella quota attive/vuote.
    Si usano quantili, non media/deviazione standard, perché la distribuzione
    dei rate per IP è asimmetrica e le code (p99/max) sono ciò che conta.
    """
    vuote = {
        "totali": 0, "attive": 0, "quota_attive": None, "quota_vuote": None,
        "p50": None, "p90": None, "p99": None, "max": None,
    }
    if not eventi:
        return vuote
    inizio = min(evento["timestamp_utc"] for evento in eventi)
    conteggi: Counter[tuple[str, int]] = Counter()
    indirizzi: set[str] = set()
    for evento in eventi:
        indirizzo = str(evento["ip"])
        indirizzi.add(indirizzo)
        indice = int(
            (evento["timestamp_utc"] - inizio).total_seconds() // finestra_sec
        )
        conteggi[(indirizzo, indice)] += 1
    n_finestre = max(indice for _, indice in conteggi) + 1
    totali = len(indirizzi) * n_finestre
    rate = [float(valore) for valore in conteggi.values()]
    return {
        "totali": totali,
        "attive": len(rate),
        "quota_attive": len(rate) / totali,
        "quota_vuote": 1.0 - len(rate) / totali,
        "p50": _percentile(rate, 50),
        "p90": _percentile(rate, 90),
        "p99": _percentile(rate, 99),
        "max": max(rate),
    }


def _statistiche_sessioni(
    eventi: list[dict[str, Any]], gap_sec: int, ore: float
) -> dict[str, Any]:
    """Sessioni per IP: un gap strettamente maggiore di `gap_sec` le separa.

    Durate e richieste mediane (non medie) perché poche sessioni lunghe
    sposterebbero molto la media pur essendo una coda rara.
    """
    per_ip: dict[str, list[Any]] = defaultdict(list)
    for evento in eventi:
        per_ip[str(evento["ip"])].append(evento["timestamp_utc"])
    durate: list[float] = []
    richieste: list[float] = []
    for tempi in per_ip.values():
        tempi.sort()
        inizio = ultimo = tempi[0]
        numero = 1
        for istante in tempi[1:]:
            if (istante - ultimo).total_seconds() > gap_sec:
                durate.append((ultimo - inizio).total_seconds())
                richieste.append(float(numero))
                inizio = istante
                numero = 1
            else:
                numero += 1
            ultimo = istante
        durate.append((ultimo - inizio).total_seconds())
        richieste.append(float(numero))
    numero_sessioni = len(durate)
    numero_ip = len(per_ip)
    return {
        "numero": numero_sessioni,
        "sessioni_per_ip_ora": (
            numero_sessioni / (numero_ip * ore) if numero_ip and ore > 0 else None
        ),
        "durata_mediana_sec": _percentile(durate, 50),
        "richieste_median": _percentile(richieste, 50),
    }


def _quote_status(eventi: list[dict[str, Any]]) -> dict[str, float | None]:
    conteggi: Counter[str] = Counter()
    for evento in eventi:
        try:
            codice = int(evento.get("status"))
        except (TypeError, ValueError):
            conteggi["altre"] += 1
            continue
        classe = f"{codice // 100}xx" if 100 <= codice < 600 else "altre"
        conteggi[classe if classe in _CLASSI_STATUS else "altre"] += 1
    totale = len(eventi)
    return {
        classe: (conteggi[classe] / totale if totale else None)
        for classe in _CLASSI_STATUS
    }


def _top(conteggi: Counter[str], totale: int) -> list[tuple[str, int, float | None]]:
    ordinati = sorted(conteggi.items(), key=lambda voce: (-voce[1], voce[0]))[:_TOP]
    return [
        (nome, numero, numero / totale if totale else None)
        for nome, numero in ordinati
    ]


def _statistiche_query(eventi: list[dict[str, Any]]) -> dict[str, Any]:
    """Valori distinti per coppia (path, parametro query)."""
    valori: dict[tuple[str, str], set[str]] = defaultdict(set)
    for evento in eventi:
        percorso = str(evento.get("path", ""))
        for coppia in evento.get("query_pairs", []) or []:
            if len(coppia) >= 2:
                valori[(percorso, str(coppia[0]))].add(str(coppia[1]))
    conteggi = [float(len(v)) for v in valori.values()]
    top = sorted(
        (
            (f"{percorso}?{chiave}", len(v))
            for (percorso, chiave), v in valori.items()
        ),
        key=lambda voce: (-voce[1], voce[0]),
    )[:_TOP]
    return {
        "coppie": len(valori),
        "p50": _percentile(conteggi, 50),
        "p95": _percentile(conteggi, 95),
        "max": max(conteggi) if conteggi else None,
        "top": top,
    }


def _metrica_meta(
    eventi: list[dict[str, Any]], ore: float, finestra_sec: int, gap_sec: int
) -> dict[str, Any]:
    return {
        "eventi": len(eventi),
        "ore": ore,
        "richieste_ora": len(eventi) / ore if ore > 0 else None,
        "quota_finestre_attive": _statistiche_finestre(eventi, finestra_sec)[
            "quota_attive"
        ],
        "quota_5xx": _quote_status(eventi)["5xx"],
        "sessioni_per_ip_ora": _statistiche_sessioni(eventi, gap_sec, ore)[
            "sessioni_per_ip_ora"
        ],
    }


def analizza_eventi(
    eventi: list[dict[str, Any]],
    *,
    ore: float,
    finestra_sec: int,
    gap_sec: int,
    run: str = "",
) -> dict[str, Any]:
    """Analizza una run ripulita dagli eventi d'attacco (funzione pura).

    Lo split prima/seconda metà è temporale (non per numero di eventi) così i
    tassi per ora sono confrontabili; è ancorato agli eventi per restare puro.
    """
    if ore <= 0:
        raise ValueError(f"diagnostica: durata non positiva: {ore!r}")
    if finestra_sec <= 0:
        raise ValueError(f"diagnostica: finestra non positiva: {finestra_sec!r}")
    if gap_sec < 0:
        raise ValueError(f"diagnostica: gap negativo: {gap_sec!r}")

    tempi = [evento["timestamp_utc"] for evento in eventi]
    if tempi and min(tempi) != max(tempi):
        inizio, fine = min(tempi), max(tempi)
        meta = inizio + (fine - inizio) / 2
        prima = [e for e in eventi if e["timestamp_utc"] < meta]
        seconda = [e for e in eventi if e["timestamp_utc"] >= meta]
    else:
        prima, seconda = list(eventi), []
    ore_meta = ore / 2
    metodi = Counter(str(evento.get("method", "")) for evento in eventi)
    percorsi = Counter(str(evento.get("path", "")) for evento in eventi)
    return {
        "run": run,
        "eventi": len(eventi),
        "ore": ore,
        "richieste_ora": len(eventi) / ore,
        "richieste_sec": len(eventi) / (ore * 3600),
        "ip": len({str(evento.get("ip", "")) for evento in eventi}),
        "finestre": _statistiche_finestre(eventi, finestra_sec),
        "sessioni": _statistiche_sessioni(eventi, gap_sec, ore),
        "status": _quote_status(eventi),
        "metodi": _top(metodi, len(eventi)),
        "percorsi": {"distinti": len(percorsi), "top": _top(percorsi, len(eventi))},
        "query": _statistiche_query(eventi),
        "prima_meta": _metrica_meta(prima, ore_meta, finestra_sec, gap_sec),
        "seconda_meta": _metrica_meta(seconda, ore_meta, finestra_sec, gap_sec),
    }


def _num(valore: float | None) -> str:
    if valore is None:
        return "—"
    return str(valore) if isinstance(valore, int) else formatta_metrica(valore)


def _pct(valore: float | None) -> str:
    return "—" if valore is None else f"{formatta_metrica(valore * 100)}%"


def _tabella(intestazioni: list[str], righe: list[list[Any]]) -> list[str]:
    return [
        "| " + " | ".join(intestazioni) + " |",
        "| " + " | ".join("---" for _ in intestazioni) + " |",
    ] + [
        "| " + " | ".join(str(cella) for cella in riga) + " |" for riga in righe
    ]


def _formatta_top(elementi: list[tuple[str, int, float | None]]) -> str:
    if not elementi:
        return "—"
    return ", ".join(
        f"`{nome}` {numero} ({_pct(quota)})" for nome, numero, quota in elementi
    )


def rendi_markdown(
    analisi: list[dict[str, Any]], *, finestra_sec: int, gap_sec: int
) -> str:
    """Rende il report Markdown deterministico; nessun gate sulle differenze."""
    righe = [
        "# Diagnostica rappresentatività traffico normale",
        "",
        "Report informativo: nessun gate e nessun errore se le distribuzioni differiscono.",
        f"Finestre di rate: {finestra_sec} s per IP; sessioni: gap > {gap_sec} s.",
        "",
        "## Riepilogo",
        "",
    ]
    righe += _tabella(
        ["Run", "Eventi normali", "Durata (h)", "Richieste/h", "Richieste/s", "IP"],
        [
            [
                f"`{dato['run']}`", dato["eventi"], _num(dato["ore"]),
                _num(dato["richieste_ora"]), _num(dato["richieste_sec"]),
                dato["ip"],
            ]
            for dato in analisi
        ],
    )
    for dato in analisi:
        finestre, sessioni, status = (
            dato["finestre"], dato["sessioni"], dato["status"]
        )
        extra = ", ".join(
            f"{classe} {_pct(status[classe])}"
            for classe in ("1xx", "altre")
            if status[classe]
        )
        extra_testo = f"; {extra}" if extra else ""
        righe += ["", f"## Run `{dato['run']}`", "", "### Finestre di rate per IP", ""]
        righe += _tabella(
            ["Totali", "Attive", "Quote attive", "Quote vuote", "p50", "p90",
             "p99", "max"],
            [[
                finestre["totali"], finestre["attive"],
                _pct(finestre["quota_attive"]), _pct(finestre["quota_vuote"]),
                _num(finestre["p50"]), _num(finestre["p90"]),
                _num(finestre["p99"]), _num(finestre["max"]),
            ]],
        )
        righe += ["", "### Sessioni", ""]
        righe += _tabella(
            ["Sessioni", "Sessioni/IP/h", "Durata mediana (s)",
             "Richieste mediane/sessione"],
            [[
                sessioni["numero"], _num(sessioni["sessioni_per_ip_ora"]),
                _num(sessioni["durata_mediana_sec"]),
                _num(sessioni["richieste_median"]),
            ]],
        )
        query = dato["query"]
        righe += [
            "",
            "### Path, metodi, parametri query e status",
            "",
            f"- Metodi: {_formatta_top(dato['metodi'])}.",
            (
                f"- Path distinti: {dato['percorsi']['distinti']}; top: "
                f"{_formatta_top(dato['percorsi']['top'])}."
            ),
            (
                f"- Query: {query['coppie']} coppie (path, parametro); valori "
                f"distinti p50 {_num(query['p50'])}, p95 {_num(query['p95'])}, "
                f"max {_num(query['max'])}; top: "
                + (
                    ", ".join(f"`{nome}` {n}" for nome, n in query["top"])
                    or "—"
                )
                + "."
            ),
            (
                f"- Status: 2xx {_pct(status['2xx'])}, 3xx {_pct(status['3xx'])}, "
                f"4xx {_pct(status['4xx'])}, 5xx {_pct(status['5xx'])}"
                f"{extra_testo}."
            ),
            "",
            "### Stabilità interna: prima vs seconda metà",
            "",
        ]
        righe += _tabella(
            ["Metà", "Eventi", "Durata (h)", "Richieste/h", "Finestre attive",
             "Quota 5xx", "Sessioni/IP/h"],
            [
                [
                    etichetta, dato[chiave]["eventi"], _num(dato[chiave]["ore"]),
                    _num(dato[chiave]["richieste_ora"]),
                    _pct(dato[chiave]["quota_finestre_attive"]),
                    _pct(dato[chiave]["quota_5xx"]),
                    _num(dato[chiave]["sessioni_per_ip_ora"]),
                ]
                for etichetta, chiave in (
                    ("Prima metà", "prima_meta"),
                    ("Seconda metà", "seconda_meta"),
                )
            ],
        )
    return "\n".join(righe) + "\n"


def main() -> int:
    base = _base(None)
    try:
        config = load_config(base / "config" / "config.env")
        finestra_sec = int(config["WINDOW_SIZE_SEC"])
        gap_sec = int(config["PROGRESSIONE_SESSION_GAP_SEC"])
        analisi: list[dict[str, Any]] = []
        for chiave, con_attacchi in (
            ("RUNS_TRAIN", False), ("RUNS_CAL", False), ("RUNS_TEST", True)
        ):
            for run in lista_run(config, chiave):
                contesto = carica_contesto(
                    run, base, config, con_attacchi=con_attacchi
                )
                analisi.append(
                    analizza_eventi(
                        eventi_normali(contesto), ore=contesto.ore,
                        finestra_sec=finestra_sec, gap_sec=gap_sec, run=run,
                    )
                )
        sys.stdout.write(
            rendi_markdown(analisi, finestra_sec=finestra_sec, gap_sec=gap_sec)
        )
    except (KeyError, ValueError, FileNotFoundError) as errore:
        print(f"diagnostica_traffico: {errore}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
