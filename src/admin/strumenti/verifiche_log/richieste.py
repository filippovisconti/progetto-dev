#!/usr/bin/env python3
"""Richieste di prova e invio da container effimero sulla rete isolata."""

from __future__ import annotations

import json
from typing import Any

from .ambiente import run_cmd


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
    *,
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
