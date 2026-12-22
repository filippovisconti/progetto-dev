#!/usr/bin/env python3
"""Operazioni su manifest e tempi delle run di traffico e della campagna d'attacco."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

DURATION_RE = re.compile(r"([1-9][0-9]*)([smh])")
DURATION_MULTIPLIER = {"s": 1, "m": 60, "h": 3600}
DOCKER_TIMEOUT_SEC = 60


def parse_timespan_seconds(raw: str) -> int:
    """Converte durate tipo 60s/2m/1h in secondi (stesso formato di 01_genera_traffico.sh)."""
    cleaned = raw.strip()
    match = DURATION_RE.fullmatch(cleaned)
    if match is None:
        raise ValueError(
            f'durata non valida "{cleaned}" (attesi es. 60s, 2m, 1h)'
        )
    return int(match.group(1)) * DURATION_MULTIPLIER[match.group(2)]


def read_manifest(path: Path) -> dict[str, object]:
    """Legge il manifest JSON di una run."""
    return json.loads(path.read_text(encoding="utf-8"))


def write_manifest(path: Path, manifest: dict[str, object]) -> None:
    """Scrive il manifest JSON con indentazione stabile e newline finale."""
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def create_manifest(
    path: Path, run: str, profile: str, seed: int, users: int, duration_sec: int
) -> None:
    """Crea il manifest con start_run_utc e planned_end_utc in UTC."""
    start = datetime.now(UTC)
    payload = {
        "run": run,
        "profile": profile,
        "seed": seed,
        "users": users,
        "start_run_utc": start.isoformat().replace("+00:00", "Z"),
        "planned_end_utc": (start + timedelta(seconds=duration_sec))
        .isoformat()
        .replace("+00:00", "Z"),
    }
    write_manifest(path, payload)


def close_manifest(path: Path) -> None:
    """Aggiunge end_run_utc al manifest di una run conclusa."""
    manifest = read_manifest(path)
    manifest["end_run_utc"] = (
        datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )
    write_manifest(path, manifest)


def wait_attack_start(path: Path, delay_sec: int) -> None:
    """Attende start_run_utc + delay: la finestra della campagna parte dal manifest."""
    manifest = read_manifest(path)
    start = datetime.fromisoformat(
        str(manifest["start_run_utc"])
    )
    remaining = start.timestamp() + delay_sec - time.time()
    if remaining > 0:
        time.sleep(remaining)


def compute_deadline(path: Path, margin_sec: int) -> str:
    """Calcola planned_end_utc - margine in UTC (nessun `date -d` GNU-only)."""
    manifest = read_manifest(path)
    planned_end = datetime.fromisoformat(
        str(manifest["planned_end_utc"])
    )
    deadline = (planned_end - timedelta(seconds=margin_sec)).astimezone(UTC)
    return deadline.isoformat().replace("+00:00", "Z")


def finalize_run(
    manifest_path: Path,
    container: str,
    access_log: str,
    dest_path: Path,
    display_path: str,
) -> None:
    """Chiude il manifest e copia il log Nginx se il container è attivo."""
    close_manifest(manifest_path)
    inspect = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container],
        stdout=subprocess.PIPE,
        text=True,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=DOCKER_TIMEOUT_SEC,
    )
    if inspect.stdout.strip() != "true":
        print("ATTENZIONE: container nginx non attivo, log non copiato.", file=sys.stderr)
        return
    result = subprocess.run(
        ["docker", "exec", container, "cat", access_log],
        capture_output=True,
        check=False,
        timeout=DOCKER_TIMEOUT_SEC,
    )
    try:
        dest_path.write_bytes(result.stdout)
        copied = True
    except OSError:
        copied = False
    if result.returncode == 0 and copied:
        print(f"OK    log Nginx copiato in {display_path}")
    else:
        print("ATTENZIONE: copia del log Nginx fallita.", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="comando", required=True)

    p_durata = sub.add_parser("durata")
    p_durata.add_argument("valore")

    p_crea = sub.add_parser("crea")
    p_crea.add_argument("manifest", type=Path)
    p_crea.add_argument("run")
    p_crea.add_argument("profile")
    p_crea.add_argument("seed", type=int)
    p_crea.add_argument("users", type=int)
    p_crea.add_argument("duration_sec", type=int)

    p_attendi = sub.add_parser("attendi")
    p_attendi.add_argument("manifest", type=Path)
    p_attendi.add_argument("delay_sec", type=int)

    p_scadenza = sub.add_parser("scadenza")
    p_scadenza.add_argument("manifest", type=Path)
    p_scadenza.add_argument("margin_sec", type=int)

    p_finalizza = sub.add_parser("finalizza")
    p_finalizza.add_argument("manifest", type=Path)
    p_finalizza.add_argument("container")
    p_finalizza.add_argument("access_log")
    p_finalizza.add_argument("dest_path", type=Path)
    p_finalizza.add_argument("display_path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.comando == "durata":
            print(parse_timespan_seconds(args.valore))
        elif args.comando == "crea":
            create_manifest(
                args.manifest,
                args.run,
                args.profile,
                args.seed,
                args.users,
                args.duration_sec,
            )
        elif args.comando == "attendi":
            wait_attack_start(args.manifest, args.delay_sec)
        elif args.comando == "scadenza":
            print(compute_deadline(args.manifest, args.margin_sec))
        elif args.comando == "finalizza":
            finalize_run(
                args.manifest,
                args.container,
                args.access_log,
                args.dest_path,
                args.display_path,
            )
    except (KeyError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERRORE: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
