"""Scrittura degli esempi di allarmi per la relazione (`allarmi_esempi.md`)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.esperimento import spiegazione
from src.esperimento.rilevatori.comuni import Allarme, ordina_eventi

from .caricamento import (
    ContestoRun,
    _base,
    _richieste_per_episodio,
)
from .incidenti import _allarme_copre_episodio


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


def scrivi_esempi_allarmi(
    risultati: dict[str, Any],
    test_contexts: list[ContestoRun],
    config: dict[str, str],
    root: Path | None = None,
) -> Path:
    """Genera `results/allarmi_esempi.md` dagli allarmi e dagli episodi reali."""
    base = _base(root)
    rilevatori = risultati.get("rilevatori", {})
    esempi: list[dict[str, Any]] = []
    tipi: set[str] = set()
    for contesto in test_contexts:
        for episodio in contesto.episodi:
            tipo = str(episodio.get("tipo_attacco") or episodio.get("famiglia") or "")
            if tipo:
                tipi.add(tipo)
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
    percorso = base / config["RESULTS_DIR"] / spiegazione.NOME_FILE_ESEMPI
    return spiegazione.scrivi_esempi_allarmi(percorso, esempi, sorted(tipi))
