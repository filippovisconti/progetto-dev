#!/usr/bin/env python3
"""Estrazione dal log Nginx e validazione delle voci della verifica."""

from __future__ import annotations

import json
from typing import Any

from .ambiente import HEX_ESCAPE_RE, REQUIRED_FIELDS


def estrai_voci(
    righe: list[str], user_agent: str
) -> tuple[list[dict[str, Any]], int, int]:
    """Seleziona le righe dell'UA di prova, sanifica \\xNN e decodifica il JSON."""
    matched_entries: list[dict[str, Any]] = []
    invalid_lines = 0
    hex_sanitized_count = 0

    for line in righe:
        if user_agent not in line:
            continue
        sanitized = HEX_ESCAPE_RE.sub(r"\\u00\1", line)
        if sanitized != line:
            hex_sanitized_count += 1
        try:
            entry = json.loads(sanitized)
        except json.JSONDecodeError as exc:
            invalid_lines += 1
            print(f"[ERRORE] Riga JSON non valida: {exc}")
            continue
        matched_entries.append(entry)
    return matched_entries, invalid_lines, hex_sanitized_count


def valida_voci(
    matched_entries: list[dict[str, Any]],
    test_ip: str,
    attese: int,
    invalid_lines: int,
) -> int:
    """Verifica campi obbligatori, IP di prova e body POST; restituisce il conteggio errori."""
    errors = 0
    if len(matched_entries) != attese or invalid_lines > 0:
        errors += 1

    for idx, entry in enumerate(matched_entries, start=1):
        missing = sorted(REQUIRED_FIELDS - set(entry.keys()))
        if missing:
            print(
                f"  [ERRORE] Richiesta {idx} ({entry.get('method')} {entry.get('uri')}): campi mancanti {missing}"
            )
            errors += 1
        if entry.get("ip") != test_ip:
            print(
                f"  [ERRORE] Richiesta {idx}: IP atteso {test_ip}, trovato {entry.get('ip')}"
            )
            errors += 1

        if entry.get("method") == "POST":
            body = entry.get("body") or ""
            status = "OK" if body else "VUOTO"
            print(
                f"  - POST {entry.get('uri')} (HTTP {entry.get('status')}): "
                f"body={status}, lunghezza={len(body)} caratteri"
            )
            if not body:
                print(
                    "    [ATTENZIONE] $request_body vuoto: valutare attivazione piano B njs (D14) "
                    "oppure verificare client_body_buffer_size."
                )
                # Il controllo di uscita richiede il body su tutte le POST.
                errors += 1
    return errors
