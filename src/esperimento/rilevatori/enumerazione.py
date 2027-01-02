"""Componente di enumerazione: ID numerici, template, query, metodo ed esiti.

Per ogni (finestra, IP) normalizza i path sostituendo i segmenti numerici con
`{n}` e calcola un punteggio grezzo deterministico additivo:
- ID numerici distinti sul template più enumerato, con memoria breve
  (`ENUMERAZIONE_ID_HISTORY_WINDOWS`) per non perdere l'IDOR lento;
- template mai visti in train;
- valori distinti sul parametro query più enumerato;
- coppie `(metodo, template)` sconosciute o rare viste in train, con peso
  decrescente `1/(1+conteggio)` e quindi massimo per le coppie sconosciute;
- eccesso di esiti 401/403/404 per template rispetto alla quota normale
  appresa in train (il 404 normale non viene trattato come attacco: conta solo
  l'eccesso oltre la quota appresa, mentre la soglia operativa è calibrata su
  cal dal framework di 03_hybrid).
Il vocabolario si apprende SOLO da train; nessun registro attacchi, `ip` è
solo chiave di raggruppamento.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from src.esperimento.impostazioni import DEFAULTS
from src.esperimento.rilevatori.comuni import arrotonda_score, finestre_per_ip

STATI_SOSPETTI = frozenset({401, 403, 404})
_METODO_DEFAULT = "GET"


@dataclass(frozen=True)
class Vocabolario:
    """Statistiche normali apprese SOLO da train, senza etichette d'attacco."""

    templates: frozenset[str]
    coppie_metodo_template: dict[tuple[str, str], int]
    esiti_template: dict[str, tuple[int, int]]  # (sospetti, totale) in train
    appreso: bool = True


def normalizza_path(path: str) -> str:
    """Sostituisce i segmenti numerici del path con il segnaposto `{n}`."""
    return "/".join(
        "{n}" if segmento.isdigit() else segmento for segmento in path.split("/")
    )


def normalizza_valore_parametro(valore: str) -> str:
    """Collassa i valori numerici a `{n}`, lascia le stringhe invariate.

    Evita che un parametro con id incrementali sembri enumerazione arbitraria;
    una scansione con valori testuali distinti (es. `ffuf` su `q=...`) resta
    invece conteggiata.
    """
    return "{n}" if valore.isdigit() else valore


def _metodo(evento: dict[str, Any]) -> str:
    return str(evento.get("method") or _METODO_DEFAULT)


def _stato(evento: dict[str, Any]) -> int:
    try:
        return int(evento.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def impara_template(train: list[dict[str, Any]]) -> set[str]:
    """Template di path normali appresi SOLO da train."""
    return {normalizza_path(str(evento.get("path", ""))) for evento in train}


def impara_vocabolario(train: list[dict[str, Any]]) -> Vocabolario:
    """Vocabolario normale da train: template, coppie (metodo, template), esiti."""
    templates: set[str] = set()
    coppie: dict[tuple[str, str], int] = {}
    esiti: dict[str, tuple[int, int]] = {}
    for evento in train:
        template = normalizza_path(str(evento.get("path", "")))
        templates.add(template)
        coppia = (_metodo(evento), template)
        coppie[coppia] = coppie.get(coppia, 0) + 1
        sospetti, totale = esiti.get(template, (0, 0))
        if _stato(evento) in STATI_SOSPETTI:
            sospetti += 1
        esiti[template] = (sospetti, totale + 1)
    return Vocabolario(frozenset(templates), coppie, esiti)


def _vocabolario(vocabolario_o_template: Vocabolario | set[str]) -> Vocabolario:
    """Accetta anche il solo set di template (stato legacy senza metodo/esiti)."""
    if isinstance(vocabolario_o_template, Vocabolario):
        return vocabolario_o_template
    return Vocabolario(
        frozenset(vocabolario_o_template), {}, {}, appreso=False
    )


def _finestre_storia_id(config: dict[str, str]) -> int:
    """Numero di finestre della memoria breve degli ID (1 = solo corrente)."""
    grezzo = config.get(
        "ENUMERAZIONE_ID_HISTORY_WINDOWS",
        DEFAULTS["ENUMERAZIONE_ID_HISTORY_WINDOWS"],
    )
    try:
        finestre = int(grezzo)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"enumerazione: ENUMERAZIONE_ID_HISTORY_WINDOWS non intero {grezzo!r}"
        ) from exc
    if finestre < 1:
        raise ValueError(
            "enumerazione: ENUMERAZIONE_ID_HISTORY_WINDOWS deve essere >= 1 "
            f"(valore {finestre})"
        )
    return finestre


def _contributo_metodo(
    coppie: set[tuple[str, str]],
    vocabolario: Vocabolario,
    config: dict[str, str],
) -> tuple[float, int, str]:
    """Peso crescente per coppie (metodo, template) sconosciute o rare in train."""
    if not vocabolario.appreso or not coppie:
        return 0.0, 0, ""
    contributo = 0.0
    sconosciute = 0
    migliore_etichetta = ""
    migliore_peso = -1.0
    # Ordine esplicito: a parità di peso vince la coppia lessicografica minore.
    for coppia in sorted(coppie):
        conteggio = vocabolario.coppie_metodo_template.get(coppia, 0)
        peso = 1.0 / (1 + conteggio)
        if conteggio == 0:
            sconosciute += 1
        contributo += peso
        etichetta = f"{coppia[0]} {coppia[1]}"
        if peso > migliore_peso:
            migliore_etichetta = etichetta
            migliore_peso = peso
    return arrotonda_score(contributo, config), sconosciute, migliore_etichetta


def _contributo_esiti(
    esiti: dict[str, tuple[int, int]],
    vocabolario: Vocabolario,
    config: dict[str, str],
) -> tuple[float, int, str]:
    """Eccesso massimo di 401/403/404 per template sulla quota normale di train.

    Si usa la differenza rispetto al valore atteso (`quota_train * totale_finestra`)
    e non il conteggio grezzo: un 404 normale frequente in train non deve
    allarmare, mentre un picco concentrato sullo stesso template sì. La soglia
    operativa resta comunque calibrata su cal, non qui.
    """
    if not vocabolario.appreso or not esiti:
        return 0.0, 0, ""
    migliore_template = ""
    migliore_sospetti = 0
    migliore_eccesso = 0.0
    for template in sorted(esiti):
        sospetti, totale = esiti[template]
        sospetti_train, totale_train = vocabolario.esiti_template.get(
            template, (0, 0)
        )
        quota = sospetti_train / totale_train if totale_train else 0.0
        eccesso = max(0.0, sospetti - quota * totale)
        if eccesso > migliore_eccesso:
            migliore_template = template
            migliore_sospetti = sospetti
            migliore_eccesso = eccesso
    return (
        arrotonda_score(migliore_eccesso, config),
        migliore_sospetti,
        migliore_template,
    )


def punteggi_finestra(
    events: list[dict[str, Any]],
    vocabolario_o_template: Vocabolario | set[str],
    config: dict[str, str],
) -> dict[tuple[datetime, str], dict[str, Any]]:
    """Punteggio grezzo di enumerazione per ciascuna (finestra, IP) attiva."""
    vocabolario = _vocabolario(vocabolario_o_template)
    finestra_sec = int(config["WINDOW_SIZE_SEC"])
    storia_finestre = _finestre_storia_id(config)
    orizzonte = timedelta(seconds=storia_finestre * finestra_sec)
    # Memoria causale per (IP, template): solo finestre precedenti entro l'orizzonte.
    memoria: dict[tuple[str, str], list[tuple[datetime, set[str]]]] = {}
    risultati: dict[tuple[datetime, str], dict[str, Any]] = {}
    for fine, ip, eventi_finestra in finestre_per_ip(events, finestra_sec):
        per_template: dict[str, set[str]] = {}
        per_parametro: dict[tuple[str, str], set[str]] = {}
        coppie_metodo: set[tuple[str, str]] = set()
        esiti: dict[str, tuple[int, int]] = {}
        for evento in eventi_finestra:
            path = str(evento.get("path", ""))
            template = normalizza_path(path)
            per_template.setdefault(template, set()).add(path)
            coppie_metodo.add((_metodo(evento), template))
            sospetti, totale = esiti.get(template, (0, 0))
            if _stato(evento) in STATI_SOSPETTI:
                sospetti += 1
            esiti[template] = (sospetti, totale + 1)
            for nome, valore in evento.get("query_pairs", []) or []:
                per_parametro.setdefault((template, str(nome)), set()).add(
                    normalizza_valore_parametro(str(valore))
                )
        if not per_template:
            continue
        id_per_template: dict[str, set[str]] = {}
        for template in sorted(per_template):
            voci = [
                (ts, insieme)
                for ts, insieme in memoria.get((ip, template), [])
                if ts > fine - orizzonte
            ]
            uniti = set(per_template[template])
            for _, insieme in voci:
                uniti |= insieme
            id_per_template[template] = uniti
            memoria[(ip, template)] = voci + [(fine, set(per_template[template]))]
        # A parità di ID distinti vince il template lessicografico minore.
        template, valori = min(
            id_per_template.items(), key=lambda voce: (-len(voce[1]), voce[0])
        )
        id_distinti = len(valori)
        sconosciuti = sum(
            1 for nome in per_template if nome not in vocabolario.templates
        )
        if per_parametro:
            (template_param, nome_param), valori_param = min(
                per_parametro.items(), key=lambda voce: (-len(voce[1]), voce[0])
            )
            parametro_piu = f"{template_param}?{nome_param}"
            query_distinti = len(valori_param)
        else:
            parametro_piu = ""
            query_distinti = 0
        contributo_metodo, coppie_sconosciute, metodo_anomalo = _contributo_metodo(
            coppie_metodo, vocabolario, config
        )
        contributo_esiti, esiti_sospetti, template_esiti = _contributo_esiti(
            esiti, vocabolario, config
        )
        # I contributi restano espliciti e sommati: gli ID non vengono mascherati.
        punteggio = (
            id_distinti
            + sconosciuti
            + query_distinti
            + contributo_metodo
            + contributo_esiti
        )
        risultati[(fine, ip)] = {
            "punteggio": arrotonda_score(punteggio, config),
            "template_piu_enumerato": template,
            "valori_distinti_template": id_distinti,
            "id_numerici_distinti": id_distinti,
            "contributo_id": float(id_distinti),
            "template_sconosciuti": sconosciuti,
            "contributo_template_sconosciuti": float(sconosciuti),
            "parametro_piu_enumerato": parametro_piu,
            "valori_distinti_parametro": query_distinti,
            "contributo_query": float(query_distinti),
            "coppie_metodo_sconosciute": coppie_sconosciute,
            "metodo_piu_anomalo": metodo_anomalo,
            "contributo_metodo": contributo_metodo,
            "esiti_sospetti": esiti_sospetti,
            "template_esiti": template_esiti,
            "contributo_esiti": contributo_esiti,
            "path_esempio": min(valori),
        }
    return risultati
