#!/usr/bin/env python3
"""Test del proxy locale che normalizza UA/XFF degli strumenti CLI."""

from __future__ import annotations

import http.client
import importlib.machinery
import os
import socket
import sys
import threading
import time
import types
import unittest
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Self
from unittest import mock
from urllib.parse import urlsplit

if "requests" not in sys.modules:
    _stub = types.ModuleType("requests")
    _stub.RequestException = RuntimeError  # type: ignore[attr-defined]
    _stub.get = _stub.post = _stub.delete = _stub.put = lambda *a, **k: None
    _stub.Session = object  # type: ignore[attr-defined]
    _stub.__spec__ = importlib.machinery.ModuleSpec("requests", None)
    sys.modules["requests"] = _stub

from src.esperimento.attacchi import varianti
from src.esperimento.attacchi.campagna_lib import strumenti
from src.esperimento.attacchi.campagna_lib.intercettore import Intercettore

HOST = "127.0.0.1"
EPISODE_IP = "10.55.2.10"
EPISODE_UA = "cyberai-attack/test1/ep1"


class _UpstreamHandler(BaseHTTPRequestHandler):
    """Upstream finto: registra richiesta e risponde con status/body controllati."""

    def log_message(self, format: str, *args: object) -> None:
        """Silenzia il log del server finto."""

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        self.server.records.append({
            "method": self.command,
            "path": self.path,
            "headers": {name.lower(): value for name, value in self.headers.items()},
            "body": body,
        })
        if self.path.startswith("/missing"):
            status = 404
            payload = b"not found"
        elif self.path.startswith("/slow"):
            time.sleep(0.4)
            status = 200
            payload = b"slow response"
        elif self.path.startswith("/bad-gateway"):
            status = 502
            payload = b"upstream error"
        else:
            status = 201 if self.command == "POST" else 200
            payload = f"echo:{self.path}".encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Upstream", "yes")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                # L'upstream lento può scrivere quando il proxy ha già chiuso.
                pass

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


class _Upstream:
    """Context manager dell'upstream finto su una porta effimera locale."""

    def __enter__(self) -> Self:
        self.server = ThreadingHTTPServer((HOST, 0), _UpstreamHandler)
        self.server.daemon_threads = True
        self.server.records = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://{HOST}:{self.server.server_port}"
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def _request(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, http.client.HTTPMessage, bytes]:
    parts = urlsplit(base_url)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


class IntercettoreTest(unittest.TestCase):
    """Normalizzazione, preserve di richiesta/risposta, divieto esterno e cleanup."""

    def test_normalizza_ua_xff_e_preserva_richiesta_e_risposta(self) -> None:
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, Intercettore(
            upstream.url, EPISODE_IP, EPISODE_UA, sink, timeout=5.0
        ) as proxy_url:
            status, headers, body = _request(
                proxy_url,
                "PUT",
                "/rest/basket/8?x=1&y=2",
                headers={
                    "User-Agent": "ua-strumento",
                    "X-Forwarded-For": "203.0.113.9",
                    "X-Keep": "ok",
                    "Content-Type": "application/json",
                },
                body=b'{"q":1}',
            )
        self.assertEqual(status, 200)
        self.assertEqual(headers["X-Upstream"], "yes")
        self.assertEqual(body, b"echo:/rest/basket/8?x=1&y=2")
        self.assertEqual(len(upstream.server.records), 1)
        record = upstream.server.records[0]
        self.assertEqual(record["method"], "PUT")
        self.assertEqual(record["path"], "/rest/basket/8?x=1&y=2")
        self.assertEqual(record["body"], b'{"q":1}')
        self.assertEqual(record["headers"]["user-agent"], EPISODE_UA)
        self.assertEqual(record["headers"]["x-forwarded-for"], EPISODE_IP)
        self.assertEqual(record["headers"]["x-keep"], "ok")
        self.assertEqual(record["headers"]["host"], urlsplit(upstream.url).netloc)
        self.assertEqual(len(sink), 1)
        timestamp, ip, method, path, user_agent = sink[0]
        self.assertEqual(
            (ip, method, path, user_agent),
            (EPISODE_IP, "PUT", "/rest/basket/8?x=1&y=2", EPISODE_UA),
        )
        self.assertTrue(timestamp.endswith("Z"))
        self.assertEqual(datetime.fromisoformat(timestamp).tzinfo, UTC)

    def test_tutti_i_metodi_e_una_riga_per_richiesta(self) -> None:
        methods = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, Intercettore(
            upstream.url, EPISODE_IP, EPISODE_UA, sink, timeout=5.0
        ) as proxy_url:
            results = []
            for method in methods:
                body = b"x=1" if method in ("POST", "PUT", "PATCH") else None
                results.append(
                    _request(
                        proxy_url,
                        method,
                        f"/{method.lower()}?a=1",
                        headers={"User-Agent": "altro", "X-Forwarded-For": "1.1.1.1"},
                        body=body,
                    )
                )
        for method, (status, _headers, body) in zip(methods, results, strict=True):
            expected_status = 201 if method == "POST" else 200
            self.assertEqual(status, expected_status)
            if method == "HEAD":
                self.assertEqual(body, b"")
            else:
                self.assertEqual(body, f"echo:/{method.lower()}?a=1".encode())
        self.assertEqual(len(upstream.server.records), len(methods))
        for method, record in zip(methods, upstream.server.records, strict=True):
            self.assertEqual(record["method"], method)
            self.assertEqual(record["path"], f"/{method.lower()}?a=1")
            self.assertEqual(record["headers"]["user-agent"], EPISODE_UA)
            self.assertEqual(record["headers"]["x-forwarded-for"], EPISODE_IP)
        self.assertEqual(len(sink), len(methods))
        self.assertEqual(
            [(row[1], row[2], row[3], row[4]) for row in sink],
            [(EPISODE_IP, method, f"/{method.lower()}?a=1", EPISODE_UA)
             for method in methods],
        )

    def test_rifiuta_forward_fuori_target(self) -> None:
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, Intercettore(
            upstream.url, EPISODE_IP, EPISODE_UA, sink, timeout=5.0
        ) as proxy_url:
            status_ext, _headers_ext, _body_ext = _request(
                proxy_url, "GET", "http://example.com/steal"
            )
            status_https, _headers_https, _body_https = _request(
                proxy_url, "GET", "https://example.com/steal"
            )
        self.assertEqual(status_ext, 403)
        self.assertEqual(status_https, 403)
        self.assertEqual(upstream.server.records, [])
        self.assertEqual(sink, [])

    def test_upstream_irraggiungibile_nessuna_riga_e_502(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((HOST, 0))
            closed_port = sock.getsockname()[1]
        sink: list[tuple[str, str, str, str, str]] = []
        with Intercettore(
            f"http://{HOST}:{closed_port}", EPISODE_IP, EPISODE_UA, sink, timeout=1.0
        ) as proxy_url:
            proxy_port = urlsplit(proxy_url).port
            status, _headers, _body = _request(proxy_url, "GET", "/rest/x?q=1")
        self.assertEqual(status, 502)
        self.assertEqual(sink, [])
        with self.assertRaises(OSError):
            socket.create_connection((HOST, proxy_port), timeout=0.5).close()

    def test_502_dall_upstream_reale_loggato(self) -> None:
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, Intercettore(
            upstream.url, EPISODE_IP, EPISODE_UA, sink, timeout=5.0
        ) as proxy_url:
            status, _headers, _body = _request(proxy_url, "GET", "/bad-gateway")
        self.assertEqual(status, 502)
        self.assertEqual(len(upstream.server.records), 1)
        self.assertEqual(len(sink), 1)
        self.assertEqual(sink[0][3], "/bad-gateway")

    def test_timeout_lettura_proxy_registra_comunque_la_richiesta(self) -> None:
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, Intercettore(
            upstream.url, EPISODE_IP, EPISODE_UA, sink, timeout=0.15
        ) as proxy_url:
            status, _headers, _body = _request(proxy_url, "GET", "/slow?q=1")
        self.assertEqual(status, 502)
        self.assertEqual(len(sink), 1)
        self.assertEqual(sink[0][1:3], (EPISODE_IP, "GET"))
        self.assertEqual(sink[0][3], "/slow?q=1")
        self.assertEqual(sink[0][4], EPISODE_UA)
        self.assertEqual(len(upstream.server.records), 1)

    def test_chiude_server_anche_su_eccezione(self) -> None:
        with _Upstream() as upstream:
            proxy = Intercettore(upstream.url, EPISODE_IP, EPISODE_UA, None)
            with self.assertRaises(RuntimeError), proxy as proxy_url:
                port = urlsplit(proxy_url).port
                raise RuntimeError("errore simulato")
        with self.assertRaises(OSError):
            socket.create_connection((HOST, port), timeout=0.5).close()


class WrapperShellTest(unittest.TestCase):
    """Integrazione: lo strumento .sh passa dal proxy e produce una sola riga."""

    def test_wrapper_shell_usa_proxy_e_registra_una_volta(self) -> None:
        episode = varianti.Episodio(
            id_episodio="ep1",
            famiglia="scanning",
            difficolta="facile",
            tipo_attacco="scanning-ffuf-facile",
            strumento="ffuf",
            runner="ffuf.sh",
            path="/rest/products/search?q=FUZZ",
        )
        sink: list[tuple[str, str, str, str, str]] = []
        with _Upstream() as upstream, mock.patch.dict(
            os.environ,
            {"TARGET_URL": upstream.url, "WORDLIST_PATH": "/tmp/wordlist.txt"},
            clear=True,
        ):
            def fake_run(command: list[str], **kwargs: object) -> mock.Mock:
                del kwargs
                parts = urlsplit(command[1])
                path = parts.path + (f"?{parts.query}" if parts.query else "")
                connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
                connection.request("GET", path)
                response = connection.getresponse()
                response.read()
                connection.close()
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(strumenti.subprocess, "run", side_effect=fake_run):
                strumenti._wrapper(
                    episode,
                    f"{upstream.url}{episode.path}",
                    EPISODE_IP,
                    5.0,
                    EPISODE_UA,
                    sink,
                )
        self.assertEqual(len(sink), 1)
        self.assertEqual(
            (sink[0][1], sink[0][2], sink[0][3], sink[0][4]),
            (EPISODE_IP, "GET", episode.path, EPISODE_UA),
        )
        self.assertEqual(len(upstream.server.records), 1)
        record = upstream.server.records[0]
        self.assertEqual(record["path"], episode.path)
        self.assertEqual(record["headers"]["user-agent"], EPISODE_UA)
        self.assertEqual(record["headers"]["x-forwarded-for"], EPISODE_IP)


if __name__ == "__main__":
    unittest.main()
