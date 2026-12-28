#!/usr/bin/env python3
"""Scarica gli asset del dataset e verifica le impronte SHA-256."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import BinaryIO

ROOT_DIR = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT_DIR / "config" / "config.env"


def leggi_config(path: Path = CONFIG_PATH) -> dict[str, str]:
    """Legge config/config.env (chiave=valore), ignorando commenti e righe vuote."""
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
    """Nomi di file attesi in DATA_DIR e RESULTS_DIR secondo i pattern di config/config.env."""
    data_names: set[str] = set()
    results_names: set[str] = set()
    for group in ("TRAIN", "VAL", "TEST", "CHALLENGE", "CONFERMA"):
        runs = [r.strip() for r in config.get(f"RUNS_{group}", "").split(",") if r.strip()]
        for run in runs:
            data_names.add(config["LOG_FILE_PATTERN"].replace("<run>", run))
            results_names.add(config["MANIFEST_FILE_PATTERN"].replace("<run>", run))
            # Log di attacco e registro richieste esistono solo nelle run attaccate.
            if group in ("TEST", "CHALLENGE", "CONFERMA"):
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


def url_asset(repo: str, tag: str, name: str) -> str:
    """URL HTTPS diretto di un asset della release GitHub (niente API, gh o login)."""
    return f"https://github.com/{repo}/releases/download/{tag}/{name}"


def scarica_asset(
    url: str,
    destinazione: Path,
    apri: Callable[[str], BinaryIO] | None = None,
) -> None:
    """Scarica un asset; `apri` è iniettabile nei test offline."""
    opener = apri if apri is not None else urllib.request.urlopen
    try:
        with opener(url) as risposta, open(destinazione, "wb") as out:
            shutil.copyfileobj(risposta, out)
    except urllib.error.HTTPError as err:
        raise RuntimeError(
            f"Download fallito per {url}: HTTP {err.code} {err.reason}"
        ) from err
    except urllib.error.URLError as err:
        raise RuntimeError(f"Download fallito per {url}: {err.reason}") from err


def scarica_release(
    repo: str,
    tag: str,
    directory: Path,
    nomi: Iterable[str],
    apri: Callable[[str], BinaryIO] | None = None,
) -> None:
    """Scarica in directory gli asset indicati con URL HTTPS diretti della release."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in sorted(nomi):
        scarica_asset(url_asset(repo, tag, name), directory / name, apri)


def main() -> None:
    """Scarica la release, verifica le impronte e sistema i file nelle directory del progetto."""
    config = leggi_config(CONFIG_PATH)
    checksum_path = ROOT_DIR / config["CHECKSUM_FILE"]
    if not checksum_path.is_file():
        raise FileNotFoundError(f"File delle impronte mancante: {checksum_path}")
    repo = config["GITHUB_REPO"]
    if not repo or "<" in repo or ">" in repo:
        raise ValueError(
            "GITHUB_REPO non configurato in config.env: sostituire il segnaposto prima di scaricare"
        )

    # I file restano in staging finché la verifica non è passata.
    with tempfile.TemporaryDirectory(prefix="dataset-") as staging_name:
        staging = Path(staging_name)
        nomi = list(leggi_impronte(checksum_path))
        scarica_release(repo, config["RELEASE_TAG"], staging, nomi)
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
