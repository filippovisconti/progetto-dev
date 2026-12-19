#!/usr/bin/env python3
"""Verifica T1.4 (A2): controlla log JSON, X-Forwarded-For e $request_body contro Juice Shop reale."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = {
    "timestamp",
    "ip",
    "method",
    "uri",
    "status",
    "bytes_sent",
    "user_agent",
    "request_time",
    "request_id",
    "body",
}

# Stessa sanificazione prevista in T4.2 (src/dataset.py) per eventuali byte binari \xNN di Nginx
HEX_ESCAPE_RE = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")


def load_config(config_path: Path) -> dict[str, str]:
    """Carica le coppie KEY=VALUE da config.env ignorando commenti e righe vuote."""
    if not config_path.is_file():
        raise FileNotFoundError(f"File di configurazione non trovato: {config_path}")

    config: dict[str, str] = {}
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        config[key.strip()] = value.strip()
    return config


def run_cmd(
    cmd: list[str], stdin_data: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Esegue un comando di sistema con gestione esplicita degli errori."""
    result = subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Comando fallito ({' '.join(cmd)}):\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}"
        )
    return result


def get_nginx_network(container_name: str) -> str:
    """Ricava il nome effettivo della rete Docker a cui è collegato nginx."""
    res = run_cmd(
        [
            "docker",
            "inspect",
            container_name,
            "--format",
            "{{json .NetworkSettings.Networks}}",
        ]
    )
    networks = json.loads(res.stdout.strip())
    if not networks:
        raise RuntimeError(
            f"Il container '{container_name}' non è collegato ad alcuna rete Docker."
        )
    names = sorted(networks.keys())
    # Con due reti (lab_net e shop_net) il container di prova deve stare su lab_net:
    # solo lì la sorgente rientra in set_real_ip_from e l'IP di verifica resta intatto.
    for name in names:
        if name.endswith("lab_net"):
            return name
    raise RuntimeError(
        f"Il container '{container_name}' non è collegato a una rete lab_net "
        f"(reti trovate: {names}); set_real_ip_from copre solo DOCKER_INTERNAL_SUBNET."
    )


def build_test_requests(max_body_bytes: int) -> list[dict[str, Any]]:
    """Costruisce 10 richieste di prova: GET normali, 404, POST JSON di login e payload lunghi."""
    medium_payload = json.dumps({"email": "long@local", "password": "A" * 4096})
    # Payload appena sopra il buffer (se 128k) per osservare il comportamento di troncamento/temp file
    oversize_len = max_body_bytes + 4096
    oversize_payload = json.dumps(
        {"email": "oversize@local", "password": "B" * oversize_len}
    )

    return [
        {"name": "GET home", "method": "GET", "path": "/", "body": None},
        {
            "name": "GET ricerca normale",
            "method": "GET",
            "path": "/rest/products/search?q=apple",
            "body": None,
        },
        {
            "name": "GET ricerca vuota",
            "method": "GET",
            "path": "/rest/products/search?q=",
            "body": None,
        },
        {
            "name": "GET prodotti",
            "method": "GET",
            "path": "/api/Products",
            "body": None,
        },
        {
            "name": "GET 404",
            "method": "GET",
            "path": "/percorso-inesistente-t14",
            "body": None,
        },
        {
            "name": "GET challenges",
            "method": "GET",
            "path": "/api/Challenges/",
            "body": None,
        },
        {
            "name": "POST login JSON",
            "method": "POST",
            "path": "/rest/user/login",
            "body": json.dumps({"email": "test@local", "password": "demo"}),
        },
        {
            "name": "POST login caratteri speciali",
            "method": "POST",
            "path": "/rest/user/login",
            "body": json.dumps(
                {"email": "admin' OR 1=1--@local", "password": 'p"q\\r'}
            ),
        },
        {
            "name": "POST payload lungo (entro buffer)",
            "method": "POST",
            "path": "/rest/user/login",
            "body": medium_payload,
        },
        {
            "name": "POST payload oltre buffer",
            "method": "POST",
            "path": "/rest/user/login",
            "body": oversize_payload,
        },
    ]


def send_requests_from_network(
    platform: str,
    image: str,
    network: str,
    target_url: str,
    test_ip: str,
    user_agent: str,
    requests_spec: list[dict[str, Any]],
) -> None:
    """Invia le richieste da un container Python effimero nella rete isolata del progetto."""
    inline_sender = r"""
import json, sys, urllib.error, urllib.request

payload = json.load(sys.stdin)
base = payload["target_url"].rstrip("/")
headers_base = {
    "User-Agent": payload["user_agent"],
    "X-Forwarded-For": payload["test_ip"],
}

for req_spec in payload["requests"]:
    url = base + req_spec["path"]
    headers = dict(headers_base)
    data = None
    if req_spec["body"] is not None:
        data = req_spec["body"].encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=req_spec["method"])
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read(1024)
            print(f"OK   {req_spec['name']}: HTTP {resp.status}")
    except urllib.error.HTTPError as err:
        err.read(1024)
        print(f"HTTP {req_spec['name']}: HTTP {err.code}")
"""
    envelope = json.dumps(
        {
            "target_url": target_url,
            "test_ip": test_ip,
            "user_agent": user_agent,
            "requests": requests_spec,
        }
    )
    print(
        f"[T1.4] Invio di {len(requests_spec)} richieste verso {target_url} sulla rete '{network}'..."
    )
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--platform",
            platform,
            "--network",
            network,
            image,
            "python",
            "-c",
            inline_sender,
        ],
        stdin_data=envelope,
    )
    print(res.stdout.strip())


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    config = load_config(repo_root / "config.env")

    platform = config["PLATFORM"]
    python_image = config["PYTHON_SLIM_IMAGE"]
    target_url = config["TARGET_URL"]
    max_body_bytes = int(config["MAX_BODY_LOG_BYTES"])
    nginx_container = config["TARGET_HOST"]
    test_ip = config["VERIFY_IP"]
    user_agent = f"T14-Check-{uuid.uuid4().hex[:8]}"

    requests_spec = build_test_requests(max_body_bytes)
    network = get_nginx_network(nginx_container)

    send_requests_from_network(
        platform=platform,
        image=python_image,
        network=network,
        target_url=target_url,
        test_ip=test_ip,
        user_agent=user_agent,
        requests_spec=requests_spec,
    )

    access_log_path = config["NGINX_ACCESS_LOG"]
    print(
        f"[T1.4] Lettura di {access_log_path} dal container '{nginx_container}'..."
    )
    log_res = run_cmd(
        ["docker", "exec", nginx_container, "cat", access_log_path]
    )

    matched_entries: list[dict[str, Any]] = []
    invalid_lines = 0
    hex_sanitized_count = 0

    for line in log_res.stdout.splitlines():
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

    print(f"\n[T1.4] Risultati per User-Agent={user_agent}:")
    print(f"  - Righe trovate: {len(matched_entries)}/{len(requests_spec)}")
    print(f"  - Righe JSON non valide: {invalid_lines}")
    print(f"  - Righe sanificate da \\xNN: {hex_sanitized_count}")

    errors = 0
    if len(matched_entries) != len(requests_spec) or invalid_lines > 0:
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
                # Il controllo di uscita T1.4 richiede il body su tutte le POST.
                errors += 1

    if errors == 0:
        print(
            "\n[T1.4] ESITO: PASS (struttura JSON, campi e X-Forwarded-For verificati)."
        )
        print(
            "Annotare l'esito dei body POST (specialmente il payload oltre buffer) in docs/log_fasi.md."
        )
        return 0

    print(f"\n[T1.4] ESITO: FAIL ({errors} errori rilevati).")
    return 1


if __name__ == "__main__":
    sys.exit(main())

# # 1. Avvia lo stack isolato
# docker compose --env-file config.env up -d juice-shop nginx

# # 2. Attendi qualche secondo che Juice Shop sia pronto, poi lancia la verifica
# python3 scripts/verifica_t14.py
