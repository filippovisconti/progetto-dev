"""Proxy HTTP locale per normalizzare UA/XFF e registrare gli strumenti CLI."""

from __future__ import annotations

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .episodi import _request_sink_add

# Header hop-by-hop: non devono attraversare il proxy né in richiesta né in risposta.
_HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
})
_REQUEST_OVERRIDDEN = _HOP_BY_HOP | {
    "host",
    "content-length",
    "user-agent",
    "x-forwarded-for",
}


class _ProxyHTTPServer(ThreadingHTTPServer):
    """Server locale con attributi dell'episodio condivisi tra le richieste."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int]) -> None:
        super().__init__(address, _ProxyHandler)
        self.proxy_netloc = ""
        self.target_scheme = "http"
        self.target_hostname = ""
        self.target_port = 80
        self.target_host_header = ""
        self.episode_ip = ""
        self.episode_user_agent = ""
        self.request_sink: list[tuple[str, str, str, str, str]] | None = None
        self.timeout = 10.0


def _parse_target(target_url: str) -> tuple[str, str, int, str]:
    """Scompone TARGET_URL nel solo origin interno ammesso come destinazione."""
    parsed = urlsplit(target_url.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise RuntimeError(f"TARGET_URL non valido per il proxy: {target_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_header = parsed.netloc.rsplit("@", 1)[-1]
    return parsed.scheme, parsed.hostname, port, host_header


def _validated_path(raw_path: str, proxy_netloc: str) -> str | None:
    """Accetta solo path/query relativi al proxy, mai un host esterno."""
    if not raw_path or raw_path.startswith("//"):
        return None
    if "\r" in raw_path or "\n" in raw_path:
        return None
    parts = urlsplit(raw_path)
    if parts.scheme or parts.netloc:
        if parts.scheme not in ("http", "https") or parts.netloc != proxy_netloc:
            return None
        if not parts.path.startswith("/"):
            return None
        path = parts.path
    else:
        path = parts.path
    if not path.startswith("/"):
        return None
    return path + (f"?{parts.query}" if parts.query else "")


class _ProxyHandler(BaseHTTPRequestHandler):
    """Inoltra verso l'origin configurato sovrascrivendo UA e X-Forwarded-For."""

    def log_message(self, format: str, *args: object) -> None:
        """Silenzia il log standard: le richieste sono registrate dal sink."""

    def _forward(self) -> None:
        server = self.server
        assert isinstance(server, _ProxyHTTPServer)
        path = _validated_path(self.path, server.proxy_netloc)
        if path is None:
            self.close_connection = True
            self.send_error(403, "bersaglio fuori dal TARGET_URL del proxy")
            return

        method = self.command.upper()
        body = self._read_body()
        if body is None:
            return

        headers: dict[str, str] = {}
        for name, value in self.headers.items():
            if name.lower() in _REQUEST_OVERRIDDEN:
                continue
            headers[name] = value
        headers["Host"] = server.target_host_header
        headers["User-Agent"] = server.episode_user_agent
        headers["X-Forwarded-For"] = server.episode_ip

        upstream_url = f"{server.target_scheme}://{server.target_host_header}{path}"

        connection: http.client.HTTPConnection | None = None
        try:
            connection_cls = (
                http.client.HTTPSConnection
                if server.target_scheme == "https"
                else http.client.HTTPConnection
            )
            connection = connection_cls(
                server.target_hostname,
                server.target_port,
                timeout=server.timeout,
            )
            payload = body if body or method in ("POST", "PUT", "PATCH") else None
            connection.request(method, path, body=payload, headers=headers)
            # Nginx logga comunque le richieste ricevute anche se il proxy va in
            # timeout in lettura, quindi registriamo appena l'invio è riuscito:
            # un inoltro fallito per connessione rifiutata non aggiunge righe.
            _request_sink_add(
                server.request_sink,
                server.episode_ip,
                method,
                upstream_url,
                server.episode_user_agent,
            )
            response = connection.getresponse()
            status = response.status
            reason = response.reason
            response_headers = response.getheaders()
            response_body = response.read()
        except (OSError, http.client.HTTPException) as exc:
            self.close_connection = True
            self.send_error(502, f"upstream non raggiungibile: {exc}")
            return
        finally:
            if connection is not None:
                connection.close()

        upstream_length = response.headers.get("Content-Length")
        self.send_response_only(status, reason)
        for name, value in response_headers:
            if name.lower() in _HOP_BY_HOP or name.lower() == "content-length":
                continue
            self.send_header(name, value)
        if method == "HEAD" and upstream_length is not None:
            self.send_header("Content-Length", upstream_length)
        else:
            self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        if method != "HEAD" and response_body:
            self.wfile.write(response_body)

    def _read_body(self) -> bytes | None:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError:
            length = -1
        if length < 0:
            self.close_connection = True
            self.send_error(400, "Content-Length non valido")
            return None
        return self.rfile.read(length) if length else b""

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_DELETE = _forward
    do_PATCH = _forward
    do_HEAD = _forward
    do_OPTIONS = _forward


class Intercettore:
    """Context manager del proxy locale; restituisce l'URL base da passare allo strumento."""

    def __init__(
        self,
        target_url: str,
        ip: str,
        user_agent: str,
        request_sink: list[tuple[str, str, str, str, str]] | None,
        timeout: float = 10.0,
    ) -> None:
        self._scheme, self._hostname, self._port, self._host_header = _parse_target(
            target_url
        )
        self._ip = ip
        self._user_agent = user_agent
        self._request_sink = request_sink
        self._timeout = max(0.1, timeout)
        self._server: _ProxyHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> str:
        server = _ProxyHTTPServer(("127.0.0.1", 0))
        server.proxy_netloc = f"127.0.0.1:{server.server_port}"
        server.target_scheme = self._scheme
        server.target_hostname = self._hostname
        server.target_port = self._port
        server.target_host_header = self._host_header
        server.episode_ip = self._ip
        server.episode_user_agent = self._user_agent
        server.request_sink = self._request_sink
        server.timeout = self._timeout
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            name="proxy-attacco",
            daemon=True,
        )
        self._thread.start()
        return f"http://{server.proxy_netloc}"

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
