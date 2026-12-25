#!/usr/bin/env python3
"""Pipeline deterministica condivisa per costruire gli eventi e le finestre dei log.

`load_events` legge solo il log della run e il suo manifest; il nome dei file
viene dai pattern di `config/config.env` (`LOG_FILE_PATTERN`, `MANIFEST_FILE_PATTERN`).
`registro_attacchi` e `registro_richieste` non vengono mai letti: servono solo
alla valutazione. `ip` e `user_agent` restano metadati di raggruppamento, non feature.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

try:
    from src.esperimento.impostazioni import DEFAULTS
except ModuleNotFoundError:  # eseguito come script da src/esperimento/: la radice non è in sys.path
    from impostazioni import DEFAULTS

# Nginx può emettere escape \xNN non validi in JSON dentro URI/body: vanno
# convertiti in \u00NN PRIMA di json.loads, non dopo.
HEX_ESCAPE_RE = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")
PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
DURATION_RE = re.compile(r"^(\d+)([smh])$")

# Campi ammessi come feature dei modelli: escludiamo gli identificatori
# (request_id, timestamp_utc) e i metadati ip/user_agent, usati solo come
# chiavi di raggruppamento, valutazione e spiegazione.
FEATURE_FIELDS: tuple[str, ...] = (
    "method",
    "status",
    "bytes_sent",
    "request_time",
    "raw_uri",
    "path",
    "query",
    "query_pairs",
    "body",
    "body_truncated",
    "body_pairs",
    "percent_encoded_bytes",
)


@dataclass
class DatasetResult:
    """Eventi filtrati e numero di righe non parsate (mai scartate in silenzio)."""

    run: str
    events: list[dict[str, Any]]
    righe_malformate: int


@dataclass
class Window:
    """Finestra temporale semichiusa [start, end) con gli eventi che la popolano."""

    start: datetime
    end: datetime
    events: list[dict[str, Any]]


def _parse_config_file(path: Path) -> dict[str, str]:
    """Legge coppie CHIAVE=VALORE ignorando commenti e righe vuote."""
    config: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, _, value = text.partition("=")
        config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def load_config(path: Path) -> dict[str, str]:
    """Carica la configurazione con precedenza crescente:
    default di `src/esperimento/impostazioni.py` -> sibling `config.esperimento.env` (se esiste)
    -> file `path`. Commenti, righe vuote e apici esterni sono gestiti come prima.
    """
    config = dict(DEFAULTS)
    sibling = path.parent / "config.esperimento.env"
    if sibling.is_file():
        config.update(_parse_config_file(sibling))
    config.update(_parse_config_file(path))
    return config


def parse_duration(raw: str) -> int:
    """Converte durate 60s/2m/1h in secondi (stesso formato di config/config.env)."""
    match = DURATION_RE.fullmatch(str(raw).strip())
    if match is None:
        raise ValueError(f"durata non valida: {raw!r} (attesi es. 60s, 2m, 1h)")
    return int(match.group(1)) * {"s": 1, "m": 60, "h": 3600}[match.group(2)]


def parse_utc(raw: Any) -> datetime:
    """Interpreta un timestamp ISO e verifica che sia rigorosamente UTC."""
    parsed = datetime.fromisoformat(str(raw))
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"timestamp non UTC: {raw!r}")
    return parsed


def _as_int(value: Any, field: str) -> int:
    """Cast intero esplicito: un valore non valido non deve passare inosservato."""
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"campo {field!r} non intero: {value!r}") from exc


def _as_float(value: Any, field: str) -> float:
    """Cast float esplicito, con errore leggibile invece di un default muto."""
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"campo {field!r} non float: {value!r}") from exc


def decode_component(raw: str, max_passes: int) -> tuple[str, int]:
    """URL-decode al più `max_passes` volte; restituisce anche i byte %-encoded contati."""
    decoded = raw
    encoded_bytes = 0
    for _ in range(max_passes):
        found = len(PERCENT_RE.findall(decoded))
        if found == 0:
            break
        nxt = unquote(decoded)
        encoded_bytes += found
        if nxt == decoded:
            break
        decoded = nxt
    return decoded, encoded_bytes


def truncate_body(body: str, max_bytes: int) -> tuple[str, bool]:
    """Tronca in byte UTF-8 (non in caratteri) e segnala il troncamento."""
    encoded = body.encode("utf-8")
    if len(encoded) <= max_bytes:
        return body, False
    return encoded[:max_bytes].decode("utf-8", errors="replace"), True


def _stringify(value: Any) -> str:
    """Rende serializzabile un valore JSON per le coppie chiave-valore del body."""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def extract_body_pairs(body: str) -> list[tuple[str, str]]:
    """Estrae coppie chiave-valore da body JSON (oggetto) o form-urlencoded."""
    stripped = body.strip()
    if not stripped:
        return []
    if stripped[0] in "{[":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            # Body troncato o non JSON: si conserva il testo grezzo, senza coppie.
            return []
        if isinstance(data, dict):
            return [(str(key), _stringify(value)) for key, value in data.items()]
        return []  # array JSON: i tentativi usano solo oggetti, il raw resta in `body`.
    return parse_qsl(stripped, keep_blank_values=True)


def _normalize_event(
    raw: dict[str, Any], *, max_body_bytes: int, max_decode_passes: int
) -> dict[str, Any]:
    """Normalizza una riga JSON: UTC, IP, cast, URI e body."""
    ip = str(raw.get("ip", ""))
    ip = ip.removeprefix("::ffff:")
    raw_uri = str(raw.get("uri", ""))
    parts = urlsplit(raw_uri)
    path, path_percent = decode_component(parts.path, max_decode_passes)
    query, query_percent = decode_component(parts.query, max_decode_passes)
    body, body_truncated = truncate_body(str(raw.get("body", "")), max_body_bytes)
    return {
        "timestamp_utc": parse_utc(raw["timestamp"]),
        "ip": ip,
        "user_agent": str(raw.get("user_agent", "")),
        "request_id": str(raw["request_id"]),
        "method": str(raw.get("method", "")),
        "raw_uri": raw_uri,
        "path": path,
        "query": query,
        "query_pairs": parse_qsl(parts.query, keep_blank_values=True),
        "body": body,
        "body_truncated": body_truncated,
        "body_pairs": extract_body_pairs(body),
        "percent_encoded_bytes": path_percent + query_percent,
        "status": _as_int(raw.get("status"), "status"),
        "bytes_sent": _as_int(raw.get("bytes_sent"), "bytes_sent"),
        "request_time": _as_float(raw.get("request_time"), "request_time"),
    }


def _parse_log(
    path: Path, *, max_body_bytes: int, max_decode_passes: int
) -> tuple[list[dict[str, Any]], int]:
    """Sanitizza e parsifica il log, contando le righe ancora invalide."""
    events: list[dict[str, Any]] = []
    malformed = 0
    previous: datetime | None = None
    with path.open(encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(HEX_ESCAPE_RE.sub(r"\\u00\1", line))
            except json.JSONDecodeError as exc:
                malformed += 1
                print(f"riga malformata {path}:{lineno}: {exc}", file=sys.stderr)
                continue
            event = _normalize_event(
                raw, max_body_bytes=max_body_bytes, max_decode_passes=max_decode_passes
            )
            timestamp = event["timestamp_utc"]
            if previous is not None and timestamp < previous:
                # Con worker Nginx concorrenti possono esserci rarissime inversioni:
                # l'evento resta valido e _filter_and_sort impone l'ordine deterministico.
                print(
                    f"timestamp fuori ordine a {path}:{lineno}: {timestamp} < {previous}",
                    file=sys.stderr,
                )
            if previous is None or timestamp > previous:
                previous = timestamp
            events.append(event)
    return events, malformed


def _filter_and_sort(
    events: list[dict[str, Any]], cutoff: datetime
) -> list[dict[str, Any]]:
    """Applica warmup e deduplica esatta, poi ordina per (timestamp_utc, request_id)."""
    kept = [event for event in events if event["timestamp_utc"] >= cutoff]
    # setdefault conserva la prima occorrenza di ogni request_id (deduplica esatta).
    per_id: dict[str, dict] = {}
    for event in kept:
        request_id = event["request_id"]
        per_id.setdefault(request_id, event)
    deduplicated = sorted(
        per_id.values(), key=lambda event: (event["timestamp_utc"], event["request_id"])
    )
    return deduplicated


def load_manifest(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Legge il manifest della run risolvendo MANIFEST_FILE_PATTERN (fallback legacy)."""
    base = root if root is not None else Path(__file__).resolve().parents[2]
    config = config if config is not None else load_config(base / "config" / "config.env")
    pattern = config.get("MANIFEST_FILE_PATTERN", "run_<run>.json")
    filename = pattern.replace("<run>", run)
    return json.loads(
        (base / config["RESULTS_DIR"] / filename).read_text(encoding="utf-8")
    )


def lista_run(config: dict[str, str], chiave: str) -> list[str]:
    """Estrae in ordine le run dichiarate in una chiave RUNS_* di config/config.env."""
    if chiave not in config:
        raise KeyError(f"dataset: chiave di configurazione mancante: {chiave}")
    runs = [voce.strip() for voce in config[chiave].split(",") if voce.strip()]
    if not runs:
        raise ValueError(f"dataset: {chiave} non elenca alcuna run")
    return runs


def ore_normali(manifest: dict[str, Any], config: dict[str, str]) -> float:
    """Ore di traffico normale della run: durata meno il warmup, mai negativa."""
    inizio = parse_utc(manifest["start_run_utc"]) + timedelta(
        seconds=parse_duration(config[f"WARMUP_DURATION_{str(manifest['profile']).upper()}"])
    )
    fine = parse_utc(manifest["end_run_utc"])
    ore = (fine - inizio) / timedelta(hours=1)
    if ore <= 0:
        raise ValueError("dataset: manifest con durata normale non positiva")
    return ore


def _percorso_log(run: str, config: dict[str, str]) -> Path:
    """Risolve il file del log con LOG_FILE_PATTERN o, per compatibilità, la vecchia chiave."""
    if "LOG_FILE_PATTERN" in config:
        filename = config["LOG_FILE_PATTERN"].replace("<run>", run)
    else:
        legacy_key = f"{run.upper()}_LOG_FILE"
        if legacy_key not in config:
            raise KeyError(
                f"dataset: serve LOG_FILE_PATTERN o la chiave legacy {legacy_key}"
            )
        filename = config[legacy_key]
    return Path(config["DATA_DIR"]) / filename


def load_events(
    run: str,
    root: Path | None = None,
    config: dict[str, str] | None = None,
) -> DatasetResult:
    """Carica una run (train/val normali, test/challenge con attacchi già nel log).

    Il warmup dipende dal profilo nel manifest (`WARMUP_DURATION_<PROFILO>`).
    """
    base = root if root is not None else Path(__file__).resolve().parents[2]
    config = config if config is not None else load_config(base / "config" / "config.env")
    manifest = load_manifest(run, base, config)
    log_path = base / _percorso_log(run, config)
    events, malformed = _parse_log(
        log_path,
        max_body_bytes=int(config["MAX_BODY_LOG_BYTES"]),
        max_decode_passes=int(config["MAX_URL_DECODE_PASSES"]),
    )
    warmup = parse_duration(
        config[f"WARMUP_DURATION_{str(manifest['profile']).upper()}"]
    )
    cutoff = parse_utc(manifest["start_run_utc"]) + timedelta(seconds=warmup)
    print(f"[dataset] run={run} righe_malformate={malformed}", file=sys.stderr)
    return DatasetResult(
        run=run,
        events=_filter_and_sort(events, cutoff),
        righe_malformate=malformed,
    )


def build_windows(events: list[dict[str, Any]], window_size_sec: int) -> list[Window]:
    """Costruisce finestre semichiuse da `window_size_sec`, ancorate al primo evento."""
    ordered = sorted(
        events, key=lambda event: (event["timestamp_utc"], event["request_id"])
    )
    if not ordered:
        return []
    step = timedelta(seconds=window_size_sec)
    windows: list[Window] = []
    start = ordered[0]["timestamp_utc"]
    current: list[dict[str, Any]] = []
    for event in ordered:
        while event["timestamp_utc"] >= start + step:
            windows.append(Window(start, start + step, current))
            start += step
            current = []
        current.append(event)
    if current:
        windows.append(Window(start, start + step, current))
    return windows
