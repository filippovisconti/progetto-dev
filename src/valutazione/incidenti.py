"""Raggruppamento degli allarmi in incidenti e verifica di copertura degli episodi.

Il matching è per singolo episodio (stesso IP, finestra o richiesta d'attacco)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from src.dataset import parse_utc
from src.rilevatori_comuni import Allarme

from .caricamento import RichiestaAttacco


def _chiave_allarme(allarme: Allarme) -> tuple[Any, ...]:
    return (
        allarme.timestamp_utc,
        allarme.ip,
        allarme.request_id,
        allarme.finestra_start or allarme.timestamp_utc,
        allarme.finestra_end or allarme.timestamp_utc,
        allarme.score,
    )


def raggruppa_incidenti(allarmi: list[Allarme], gap_sec: int) -> list[list[Allarme]]:
    """Gruppi massimali per IP con distanza tra allarmi consecutivi <= gap_sec."""
    if gap_sec < 0:
        raise ValueError(f"raggruppa_incidenti: gap negativo {gap_sec!r}")
    per_ip: dict[str, list[Allarme]] = {}
    for allarme in allarmi:
        per_ip.setdefault(allarme.ip, []).append(allarme)
    gruppi: list[list[Allarme]] = []
    for ip in sorted(per_ip):
        ordinati = sorted(per_ip[ip], key=_chiave_allarme)
        corrente = [ordinati[0]]
        for allarme in ordinati[1:]:
            distanza = (allarme.timestamp_utc - corrente[-1].timestamp_utc).total_seconds()
            if distanza <= gap_sec:
                corrente.append(allarme)
            else:
                gruppi.append(corrente)
                corrente = [allarme]
        gruppi.append(corrente)
    gruppi.sort(key=lambda gruppo: _chiave_allarme(gruppo[0]))
    return gruppi


def _allarme_copre_episodio(
    allarme: Allarme,
    episodio: dict[str, str],
    richieste_ep: list[RichiestaAttacco] | None = None,
) -> bool:
    """Vero se l'allarme copre una richiesta d'attacco dell'episodio (stesso IP)."""
    ip_attaccante = str(episodio["ip_attaccante"])
    if allarme.ip != ip_attaccante:
        return False
    inizio = parse_utc(episodio["inizio_utc"])
    fine = parse_utc(episodio["fine_utc"])
    finestra = allarme.finestra_start is not None and allarme.finestra_end is not None
    if richieste_ep:
        if finestra:
            return any(
                richiesta.ip == ip_attaccante
                and allarme.finestra_start <= richiesta.timestamp_utc <= allarme.finestra_end
                for richiesta in richieste_ep
            )
        return any(
            richiesta.ip == ip_attaccante
            and (
                (
                    allarme.request_id
                    and richiesta.request_id is not None
                    and allarme.request_id == richiesta.request_id
                )
                # Uguaglianza di timestamp solo se almeno un request_id manca:
                # con entrambi noti, due richieste nello stesso secondo sono distinte.
                or (
                    (not allarme.request_id or richiesta.request_id is None)
                    and allarme.timestamp_utc == richiesta.timestamp_utc
                )
            )
            for richiesta in richieste_ep
        )
    # Fallback senza registro richieste: l'intervallo dell'episodio è la copertura.
    if finestra:
        return allarme.finestra_start <= fine and allarme.finestra_end >= inizio
    return inizio <= allarme.timestamp_utc <= fine


def _allarme_e_attacco(
    allarme: Allarme,
    episodi: list[dict[str, str]],
    richieste_per_ep: dict[str, list[RichiestaAttacco]],
) -> bool:
    return any(
        _allarme_copre_episodio(
            allarme, episodio, richieste_per_ep.get(str(episodio["id_episodio"]))
        )
        for episodio in episodi
    )


def _evento_e_attacco(
    evento: dict[str, Any],
    ua_episodi: set[str],
    chiavi_registro: set[tuple[datetime, str, str]],
) -> bool:
    if str(evento.get("user_agent", "")) in ua_episodi:
        return True
    return (
        evento["timestamp_utc"],
        str(evento["ip"]),
        str(evento.get("path", "")),
    ) in chiavi_registro


def _episodio_rilevato(
    allarmi: list[Allarme],
    episodio: dict[str, str],
    richieste_ep: list[RichiestaAttacco] | None,
) -> tuple[bool, float | None]:
    coprenti = [
        allarme
        for allarme in allarmi
        if _allarme_copre_episodio(allarme, episodio, richieste_ep)
    ]
    if not coprenti:
        return False, None
    primo = min(allarme.timestamp_utc for allarme in coprenti)
    inizio = parse_utc(episodio["inizio_utc"])
    return True, (primo - inizio).total_seconds()
