#!/usr/bin/env python3
"""CLI della verifica T1.4 di log JSON, X-Forwarded-For e $request_body."""

from __future__ import annotations

import uuid
from pathlib import Path

from .ambiente import VERIFY_IP, get_nginx_network, load_config, run_cmd
from .controlli import estrai_voci, valida_voci
from .richieste import build_test_requests, send_requests_from_network


def main() -> int:
    repo_root = Path(__file__).resolve().parents[4]
    config = load_config(repo_root / "config" / "config.env")

    platform = config["PLATFORM"]
    python_image = config["PYTHON_SLIM_IMAGE"]
    target_url = config["TARGET_URL"]
    max_body_bytes = int(config["MAX_BODY_LOG_BYTES"])
    nginx_container = config["TARGET_HOST"]
    test_ip = VERIFY_IP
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

    matched_entries, invalid_lines, hex_sanitized_count = estrai_voci(
        log_res.stdout.splitlines(), user_agent
    )

    print(f"\n[T1.4] Risultati per User-Agent={user_agent}:")
    print(f"  - Righe trovate: {len(matched_entries)}/{len(requests_spec)}")
    print(f"  - Righe JSON non valide: {invalid_lines}")
    print(f"  - Righe sanificate da \\xNN: {hex_sanitized_count}")

    errors = valida_voci(
        matched_entries, test_ip, len(requests_spec), invalid_lines
    )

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
