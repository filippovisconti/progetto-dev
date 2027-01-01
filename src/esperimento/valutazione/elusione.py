#!/usr/bin/env python3
"""Esperimento offline di elusione (decisione 11 e Fase 2 punto 3 di findings.md).

Si rigiocano i log della run di test:
- `rotazione_ip`: ogni richiesta d'attacco riceve un IP sintetico a rotazione
  (round-robin deterministico), spezzando i raggruppamenti per IP dei
  componenti a finestra;
- `diluizione_temporale`: per episodio i timestamp d'attacco sono stirati su
  più finestre, abbassando i conteggi per finestra.

I modelli e le soglie restano quelli calibrati su train/cal: il test eluso non
partecipa mai alla calibrazione (niente data leakage). `ip` e `user_agent`
restano metadati, non feature. Il componente payload è per richiesta e non
dipende da IP o tempo: offuscamento del payload o parametri noti restano fuori
da questo esperimento minimo.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.esperimento.dataset import lista_run, load_config, parse_utc
from src.esperimento.formattazione import (
    METRIC_DECIMAL_PLACES,
    _tabella_latex,
    formatta_metrica,
)
from src.esperimento.rilevatori.comuni import Allarme, filtra_candidati
from src.esperimento.valutazione.caricamento import carica_contesto
from src.esperimento.valutazione.dati import (
    RILEVATORI_MATRICE,
    ROOT,
    ContestoRun,
    RichiestaAttacco,
)
from src.esperimento.valutazione.esecuzione import (
    prepara_rilevatore,
    prepara_train_cal,
    punteggi_test,
    soglie_punto,
)
from src.esperimento.valutazione.metriche import (
    aggrega_run,
    metriche_per_tipo,
    valuta_run,
)

SCENARI = ("originale", "rotazione_ip", "diluizione_temporale")
COMPONENTI_REPORT = ("payload", "rate", "progressione", "enumerazione")

# Range RFC 2544 per documentazione/benchmark: fuori dal pool Locust (10.55/16),
# così gli IP ruotati non collidono con il traffico normale.
ELUSIONE_IP_PREFISSO = "198.18.0."
ELUSIONE_IP_POOL = 8

# Diluizione: allunga gli intervalli dell'episodio e garantisce almeno qualche
# finestra di ampiezza, così anche una raffica quasi istantanea si distribuisce.
ELUSIONE_FATTORE_TEMPORALE = 3.0
ELUSIONE_FINESTRE_DILUIZIONE = 3


def _formatta_delta(valore: float) -> str:
    """Variazione assoluta con segno a 2 decimali; lo zero esatto resta «0.00»."""
    arrotondato = round(valore, METRIC_DECIMAL_PLACES)
    if arrotondato == 0:
        arrotondato = 0.0
    testo = formatta_metrica(arrotondato)
    return f"+{testo}" if arrotondato > 0 else testo


def _ordina_richieste(richieste: list[RichiestaAttacco]) -> list[RichiestaAttacco]:
    return sorted(
        richieste,
        key=lambda r: (r.timestamp_utc, r.id_episodio, r.request_id or "", r.ip),
    )


def _ricostruisci(
    contesto: ContestoRun,
    *,
    nuovi_ts: dict[str, datetime] | None = None,
    nuovi_ip: dict[str, str] | None = None,
) -> ContestoRun:
    """Copia il contesto applicando solo i cambi per request_id, in ordine deterministico."""
    nuovi_ts = nuovi_ts or {}
    nuovi_ip = nuovi_ip or {}
    eventi: list[dict[str, Any]] = []
    for evento in contesto.eventi:
        copia = dict(evento)
        request_id = str(evento.get("request_id", ""))
        if request_id in nuovi_ts:
            copia["timestamp_utc"] = nuovi_ts[request_id]
        if request_id in nuovi_ip:
            copia["ip"] = nuovi_ip[request_id]
        eventi.append(copia)
    eventi.sort(key=lambda e: (e["timestamp_utc"], e["request_id"]))
    richieste = [
        replace(
            richiesta,
            timestamp_utc=nuovi_ts.get(richiesta.request_id or "", richiesta.timestamp_utc),
            ip=nuovi_ip.get(richiesta.request_id or "", richiesta.ip),
        )
        for richiesta in contesto.richieste
    ]
    return ContestoRun(
        run=contesto.run,
        eventi=eventi,
        manifest=dict(contesto.manifest),
        ore=contesto.ore,
        episodi=[dict(episodio) for episodio in contesto.episodi],
        richieste=richieste,
    )


def ruota_ip(contesto: ContestoRun, config: dict[str, str] | None = None) -> ContestoRun:
    """Assegna a ogni richiesta d'attacco un IP sintetico a rotazione deterministica."""
    ordinate = _ordina_richieste(contesto.richieste)
    nuovi_ip: dict[str, str] = {}
    for indice, richiesta in enumerate(ordinate):
        if not richiesta.request_id:
            raise ValueError("elusione: richiesta d'attacco senza request_id")
        nuovi_ip[richiesta.request_id] = (
            f"{ELUSIONE_IP_PREFISSO}{indice % ELUSIONE_IP_POOL + 1}"
        )
    return _ricostruisci(contesto, nuovi_ip=nuovi_ip)


def diluisci_tempo(
    contesto: ContestoRun, config: dict[str, str]
) -> ContestoRun:
    """Stira i timestamp d'attacco di ogni episodio su più finestre."""
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    per_episodio: dict[str, list[RichiestaAttacco]] = {}
    for richiesta in contesto.richieste:
        if not richiesta.request_id:
            raise ValueError("elusione: richiesta d'attacco senza request_id")
        per_episodio.setdefault(richiesta.id_episodio, []).append(richiesta)

    nuovi_ts: dict[str, datetime] = {}
    for id_episodio in sorted(per_episodio):
        richieste = sorted(
            per_episodio[id_episodio],
            key=lambda r: (r.timestamp_utc, r.request_id or ""),
        )
        if len(richieste) < 2:
            continue
        t0 = richieste[0].timestamp_utc
        span = (richieste[-1].timestamp_utc - t0).total_seconds()
        target = max(
            span * ELUSIONE_FATTORE_TEMPORALE,
            float(finestra_sec * ELUSIONE_FINESTRE_DILUIZIONE),
        )
        for indice, richiesta in enumerate(richieste):
            if span > 0:
                frazione = (richiesta.timestamp_utc - t0).total_seconds() / span
            else:
                frazione = indice / (len(richieste) - 1)
            nuovi_ts[richiesta.request_id] = t0 + timedelta(seconds=frazione * target)

    contesto_diluito = _ricostruisci(contesto, nuovi_ts=nuovi_ts)
    # Estende la fine dell'episodio per coprire gli attacchi diluiti (la verità
    # resta coerente con i timestamp modificati).
    per_ep_nuovi: dict[str, list[datetime]] = {}
    for richiesta in contesto_diluito.richieste:
        per_ep_nuovi.setdefault(richiesta.id_episodio, []).append(
            richiesta.timestamp_utc
        )
    for episodio in contesto_diluito.episodi:
        tempi = per_ep_nuovi.get(str(episodio["id_episodio"]), [])
        if tempi:
            fine = max(parse_utc(episodio["fine_utc"]), max(tempi))
            episodio["fine_utc"] = fine.isoformat()
    return contesto_diluito


def _valuta(
    cfg: dict[str, str],
    contesti: list[ContestoRun],
    allarmi_per_run: list[list[Allarme]],
) -> dict[str, Any]:
    risultati = [
        valuta_run(allarmi, contesto, cfg)
        for allarmi, contesto in zip(allarmi_per_run, contesti)
    ]
    return metriche_per_tipo(aggrega_run(risultati, cfg), "matrice", cfg)


def _scenari_base(
    cfg: dict[str, str], test_contexts: list[ContestoRun]
) -> dict[str, list[ContestoRun]]:
    return {
        "originale": test_contexts,
        "rotazione_ip": [ruota_ip(contesto, cfg) for contesto in test_contexts],
        "diluizione_temporale": [
            diluisci_tempo(contesto, cfg) for contesto in test_contexts
        ],
    }


def _righe_rilevatore(
    nome: str,
    modulo: Any,
    train: list[dict[str, Any]],
    cal: list[dict[str, Any]],
    cal_context: ContestoRun,
    scenari: dict[str, list[ContestoRun]],
    cfg: dict[str, str],
) -> list[dict[str, Any]]:
    righe: list[dict[str, Any]] = []
    stato, punto = prepara_rilevatore(modulo, train, cal, cal_context, cfg)
    if hasattr(modulo, "punteggi"):
        soglie = soglie_punto(punto)
        for scenario in SCENARI:
            contesti = scenari[scenario]
            candidati = [
                punteggi_test(modulo, stato, train, cal, contesto.eventi, cfg)
                for contesto in contesti
            ]
            allarmi = [
                filtra_candidati(c, soglie) for c in candidati
            ]
            righe.append(
                {
                    "scenario": scenario,
                    "rilevatore": nome,
                    "componente": "-" if nome != "02_char_distribution" else "payload",
                    "metriche": _valuta(cfg, contesti, allarmi),
                }
            )
            if nome == "03_hybrid":
                if not isinstance(soglie, dict):
                    raise ValueError("03_hybrid: attese soglie per componente")
                for componente in COMPONENTI_REPORT:
                    if componente not in soglie:
                        continue
                    allarmi_comp = []
                    for c in candidati:
                        sub = [
                            a
                            for a in c
                            if a.features.get("componente") == componente
                        ]
                        allarmi_comp.append(
                            filtra_candidati(sub, soglie[componente])
                        )
                    righe.append(
                        {
                            "scenario": scenario,
                            "rilevatore": nome,
                            "componente": componente,
                            "metriche": _valuta(cfg, contesti, allarmi_comp),
                        }
                    )
    else:
        # 01_base: regola fissa >K MAD, calibrata solo su train.
        for scenario in SCENARI:
            contesti = scenari[scenario]
            allarmi = [
                modulo.rileva(train, cal, contesto.eventi, cfg)
                for contesto in contesti
            ]
            righe.append(
                {
                    "scenario": scenario,
                    "rilevatore": nome,
                    "componente": "-",
                    "metriche": _valuta(cfg, contesti, allarmi),
                }
            )
    return righe


def _formatta_report(
    righe: list[dict[str, Any]],
    test_runs: list[str],
) -> str:
    run_elenco = ", ".join(test_runs)
    linee = [
        (
            "L'esperimento offline valuta la robustezza dei quattro rilevatori "
            "rispetto a due trasformazioni deterministiche applicate ai log della "
            f"run di test ({run_elenco}), senza ricalibrare modelli o soglie: "
            "questi restano quelli addestrati su train e calibrati su cal."
        ),
        "",
        (
            "Lo scenario `originale` usa i log senza modifiche. Lo scenario "
            "`rotazione_ip` assegna a ogni richiesta d'attacco un IP sintetico a "
            f"rotazione round-robin su {ELUSIONE_IP_POOL} indirizzi "
            f"`{ELUSIONE_IP_PREFISSO}x`, spezzando i raggruppamenti per IP dei "
            "componenti a finestra. Lo scenario `diluizione_temporale` stira i "
            "timestamp d'attacco di ogni episodio di un fattore "
            f"{ELUSIONE_FATTORE_TEMPORALE:g}, con un minimo di "
            f"{ELUSIONE_FINESTRE_DILUIZIONE} finestre."
        ),
        "",
    ]
    metriche = {
        (
            str(riga["scenario"]),
            str(riga["rilevatore"]),
            str(riga["componente"]),
        ): riga["metriche"]
        for riga in righe
    }
    identificativi = list(
        dict.fromkeys(
            (str(riga["rilevatore"]), str(riga["componente"])) for riga in righe
        )
    )

    def metriche_riga(
        scenario: str, rilevatore: str, componente: str
    ) -> dict[str, Any]:
        try:
            return metriche[(scenario, rilevatore, componente)]
        except KeyError as errore:
            raise ValueError(
                f"elusione: riga mancante {scenario}/{rilevatore}/{componente}"
            ) from errore

    def cella_recall(valori: dict[str, Any]) -> str:
        return (
            f"{formatta_metrica(float(valori['recall_episodio']))} "
            f"({int(valori['episodi_rilevati'])}/{int(valori['episodi_totali'])})"
        )

    righe_recall: list[list[str]] = []
    righe_falsi: list[list[str]] = []
    for rilevatore, componente in identificativi:
        base = metriche_riga("originale", rilevatore, componente)
        rotazione = metriche_riga("rotazione_ip", rilevatore, componente)
        diluizione = metriche_riga("diluizione_temporale", rilevatore, componente)
        righe_recall.append(
            [
                rilevatore,
                componente,
                cella_recall(base),
                cella_recall(rotazione),
                _formatta_delta(
                    float(rotazione["recall_episodio"])
                    - float(base["recall_episodio"])
                ),
                cella_recall(diluizione),
                _formatta_delta(
                    float(diluizione["recall_episodio"])
                    - float(base["recall_episodio"])
                ),
            ]
        )
        righe_falsi.append(
            [
                rilevatore,
                componente,
                formatta_metrica(float(base["falsi_incidenti_ora"])),
                formatta_metrica(float(rotazione["falsi_incidenti_ora"])),
                _formatta_delta(
                    float(rotazione["falsi_incidenti_ora"])
                    - float(base["falsi_incidenti_ora"])
                ),
                formatta_metrica(float(diluizione["falsi_incidenti_ora"])),
                _formatta_delta(
                    float(diluizione["falsi_incidenti_ora"])
                    - float(base["falsi_incidenti_ora"])
                ),
            ]
        )

    linee.extend(
        [
            (
                "Per entrambe le tabelle Δ = scenario − originale: un Δ negativo "
                "del recall indica peggioramento, un Δ positivo dei falsi "
                "incidenti/ora indica peggioramento; le variazioni sono assolute."
            ),
            "",
        ]
    )
    intestazioni = [
        "rilevatore",
        "componente",
        "originale",
        "rotazione IP",
        "Δ rotazione",
        "diluizione",
        "Δ diluizione",
    ]
    linee.extend(
        _tabella_latex(
            intestazioni,
            righe_recall,
            (
                "Recall per rilevatore e componente: originale, rotazione degli IP "
                "e diluizione temporale, con variazione assoluta."
            ),
            colonne="@{}LLLLLLL@{}",
        )
    )
    linee.extend(
        _tabella_latex(
            intestazioni,
            righe_falsi,
            (
                "Falsi incidenti/ora per rilevatore e componente: originale, "
                "rotazione degli IP e diluizione temporale, con variazione assoluta."
            ),
            colonne="@{}LLLLLLL@{}",
        )
    )
    linee.extend(
        [
            "",
            _sintesi_elusione(righe),
            "",
            (
                "Il componente `payload` (e il rilevatore "
                "`02_char_distribution`) opera per richiesta: non dipende né "
                "dall'IP né dal timestamp, quindi rotazione degli IP e diluizione "
                "temporale non lo aggirano. L'elusione del payload richiederebbe "
                "offuscamento o l'uso di parametri noti, fuori dallo scope di "
                "questo esperimento."
            ),
            "",
        ]
    )
    return "\n".join(linee)


def _sintesi_elusione(righe: list[dict[str, Any]]) -> str:
    """Riassume dai numeri delle righe l'effetto di rotazione e diluizione."""
    def recall(scenario: str, rilevatore: str, componente: str) -> float:
        for riga in righe:
            if (
                riga["scenario"] == scenario
                and riga["rilevatore"] == rilevatore
                and riga["componente"] == componente
            ):
                return float(riga["metriche"]["recall_episodio"])
        raise ValueError(f"elusione: riga mancante {scenario}/{rilevatore}/{componente}")

    def falsi_ora(scenario: str, rilevatore: str) -> float:
        for riga in righe:
            if (
                riga["scenario"] == scenario
                and riga["rilevatore"] == rilevatore
                and riga["componente"] in ("-", "payload")
            ):
                return float(riga["metriche"]["falsi_incidenti_ora"])
        raise ValueError(f"elusione: riga complessiva mancante {scenario}/{rilevatore}")

    componenti = ("payload", "rate", "progressione", "enumerazione")
    base03 = recall("originale", "03_hybrid", "-")
    rot03 = recall("rotazione_ip", "03_hybrid", "-")
    dil03 = recall("diluizione_temporale", "03_hybrid", "-")

    def descrivi_rilevatore(nome: str, componente: str) -> str:
        valori = [
            recall(scenario, nome, componente)
            for scenario in ("originale", "rotazione_ip", "diluizione_temporale")
        ]
        # Controllo esplicito: se i tre scenari coincidono si dichiara
        # l'invarianza, altrimenti il report riporta i valori reali.
        if valori[0] == valori[1] == valori[2]:
            return f"{nome} mantiene un recall di {valori[0]:.2f} in tutti gli scenari"
        return (
            f"{nome} passa da {valori[0]:.2f} (originale) a "
            f"{valori[1]:.2f} (rotazione IP) e {valori[2]:.2f} (diluizione)"
        )

    frase_01 = descrivi_rilevatore("01_base", "-")
    frase_02 = descrivi_rilevatore("02_char_distribution", "payload")
    frase_04 = descrivi_rilevatore("04_isolation_forest", "-")
    parti = [
        (
            f"Rispetto alla condizione di originale, il recall complessivo di "
            f"03_hybrid passa da {base03:.2f} a {rot03:.2f} con rotazione degli IP "
            f"e a {dil03:.2f} con diluizione temporale; i falsi incidenti/ora "
            f"passano da {falsi_ora('originale', '03_hybrid'):.2f} a "
            f"{falsi_ora('rotazione_ip', '03_hybrid'):.2f} e "
            f"{falsi_ora('diluizione_temporale', '03_hybrid'):.2f}."
        ),
        (
            "I componenti di 03_hybrid ottengono i seguenti recall (originale, "
            "rotazione IP, diluizione temporale): "
            + "; ".join(
                f"{comp} {recall('originale', '03_hybrid', comp):.2f}, "
                f"{recall('rotazione_ip', '03_hybrid', comp):.2f}, "
                f"{recall('diluizione_temporale', '03_hybrid', comp):.2f}"
                for comp in componenti
            )
            + "."
        ),
        (
            f"{frase_01}; {frase_02}; {frase_04}. Il componente payload opera "
            "per richiesta e non dipende da IP né da tempo."
        ),
    ]
    return "\n\n".join(parti)


def esegui_elusione(
    config: dict[str, str] | None = None,
    base: Path = ROOT,
) -> dict[str, Any]:
    """Esegue l'esperimento offline e scrive `results/elusione.md`."""
    cfg = config if config is not None else load_config(base / "config" / "config.env")
    train, cal, cal_context = prepara_train_cal(cfg, base)
    test_runs = lista_run(cfg, "RUNS_TEST")
    test_contexts = [carica_contesto(run, base, cfg) for run in test_runs]
    scenari = _scenari_base(cfg, test_contexts)

    righe: list[dict[str, Any]] = []
    for nome, _, modulo in RILEVATORI_MATRICE:
        righe.extend(
            _righe_rilevatore(
                nome, modulo, train, cal, cal_context, scenari, cfg
            )
        )
    report = _formatta_report(righe, test_runs)
    results_dir = base / cfg["RESULTS_DIR"]
    results_dir.mkdir(parents=True, exist_ok=True)
    percorso = results_dir / "elusione.md"
    percorso.write_text(report, encoding="utf-8")
    return {"report": str(percorso), "righe": righe}


def main() -> int:
    risultati = esegui_elusione()
    print(risultati["report"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
