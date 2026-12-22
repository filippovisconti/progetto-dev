#!/usr/bin/env python3
"""Scarica gli asset del dataset e verifica le impronte SHA-256."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = ROOT_DIR / "config.env"


def leggi_config(path: Path = CONFIG_PATH) -> dict[str, str]:
    """Legge config.env (chiave=valore), ignorando commenti e righe vuote."""
    config: dict[str, str] = {}
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip()
    return config


def distribuzione_attesa(config: dict[str, str]) -> tuple[set[str], set[str]]:
    """Nomi di file attesi in DATA_DIR e RESULTS_DIR secondo i pattern di config.env."""
    data_names: set[str] = set()
    results_names: set[str] = set()
    for group in ("TRAIN", "VAL", "TEST", "CHALLENGE"):
        runs = [r.strip() for r in config[f"RUNS_{group}"].split(",") if r.strip()]
        for run in runs:
            data_names.add(config["LOG_FILE_PATTERN"].replace("<run>", run))
            results_names.add(config["MANIFEST_FILE_PATTERN"].replace("<run>", run))
            results_names.add(config["IP_POOL_FILE_PATTERN"].replace("<run>", run))
            # Log di attacco e registro richieste esistono solo nelle run attaccate.
            if group in ("TEST", "CHALLENGE"):
                data_names.add(config["ATTACK_LOG_PATTERN"].replace("<run>", run))
                data_names.add(config["REQUEST_LOG_PATTERN"].replace("<run>", run))
    return data_names, results_names


def leggi_impronte(checksum_path: Path) -> dict[str, str]:
    """Legge le righe `<sha256>  <nome-file>`; solleva ValueError se malformate o vuote."""
    impronte: dict[str, str] = {}
    with open(checksum_path, encoding="utf-8") as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            digest, separator, name = line.partition("  ")
            if not separator or len(digest) != 64 or not name:
                raise ValueError(f"Riga {number} malformata in {checksum_path}: {line!r}")
            impronte[name] = digest
    if not impronte:
        raise ValueError(f"Nessuna impronta trovata in {checksum_path}")
    return impronte


def verifica_impronte(checksum_path: Path, directory: Path) -> dict[str, str]:
    """Verifica ogni impronta contro i file in directory (utile anche senza rete).

    Solleva FileNotFoundError se un file manca e ValueError se un byte è cambiato.
    """
    impronte = leggi_impronte(checksum_path)
    for name, expected in impronte.items():
        target = directory / name
        if not target.is_file():
            raise FileNotFoundError(f"File del dataset mancante: {target}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"Impronta diversa per {name}: atteso {expected}, trovato {actual}")
    return impronte


def scarica_release(repo: str, tag: str, directory: Path) -> None:
    """Scarica tutti gli asset della release in directory tramite GitHub CLI."""
    directory.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["gh", "release", "download", tag, "--repo", repo, "--dir", str(directory)],
        check=True,
    )


def main() -> None:
    """Scarica la release, verifica le impronte e sistema i file nelle directory del progetto."""
    config = leggi_config()
    checksum_path = ROOT_DIR / config["CHECKSUM_FILE"]
    if not checksum_path.is_file():
        raise FileNotFoundError(f"File delle impronte mancante: {checksum_path}")

    # I file restano in staging finché la verifica non è passata.
    with tempfile.TemporaryDirectory(prefix="dataset-") as staging_name:
        staging = Path(staging_name)
        scarica_release(config["GITHUB_REPO"], config["RELEASE_TAG"], staging)
        impronte = verifica_impronte(checksum_path, staging)

        data_dir = ROOT_DIR / config["DATA_DIR"]
        results_dir = ROOT_DIR / config["RESULTS_DIR"]
        data_names, results_names = distribuzione_attesa(config)
        data_dir.mkdir(parents=True, exist_ok=True)
        results_dir.mkdir(parents=True, exist_ok=True)
        for name in impronte:
            if name in data_names:
                destination = data_dir
            elif name in results_names:
                destination = results_dir
            else:
                raise ValueError(f"File non previsto dai pattern di config.env: {name}")
            shutil.copy2(staging / name, destination / name)

    print(f"OK    dataset verificato e distribuito in {config['DATA_DIR']} e {config['RESULTS_DIR']}")


if __name__ == "__main__":
    main()
