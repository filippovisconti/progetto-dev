"""Trasporto HTTP, sessioni, registro richieste e helper comuni delle challenge."""

from __future__ import annotations

import csv
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import requests

# Stesse colonne di registro_richieste_<run>.csv (D27), scritte qui per le
# richieste interne delle challenge senza duplicare il formato nella campagna.
REQUEST_LOG_COLUMNS = ("timestamp_utc", "ip", "metodo", "path", "user_agent")


class ChallengeError(RuntimeError):
    """Errore logico di una challenge (es. risposta senza token)."""


def _origin(url: str) -> str:
    """Estrae solo scheme://netloc: il path passato dalla campagna non conta."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"URL non valido (serve http(s)://host): {url!r}")
    return f"{parts.scheme}://{parts.netloc}"


def _url(origin: str, path: str, params: dict[str, Any] | None = None) -> str:
    """Costruisce un endpoint sull'origine interna, mai su host esterni."""
    url = f"{origin}{path}"
    if params:
        url = f"{url}?{urlencode(params)}"
    return url


def _new_session() -> requests.Session:
    """Sessione per challenge: stessa sessione/IP tra i passi multi-step."""
    return requests.Session()


def _request_log_path() -> str:
    """File temporaneo dove la campagna raccoglie le richieste dell'episodio."""
    return os.environ.get("CHALLENGE_REQUEST_LOG_FILE", "").strip()


def _append_request_log(url: str, ip: str, method: str, user_agent: str) -> None:
    """Accoda una richiesta d'attacco al registro richieste dell'episodio (UTC)."""
    log_path = _request_log_path()
    if not log_path:
        return
    parts = urlsplit(url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    timestamp = (
        datetime.now(UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    path_obj = Path(log_path)
    path_obj.parent.mkdir(parents=True, exist_ok=True)
    new_file = not path_obj.exists() or path_obj.stat().st_size == 0
    with path_obj.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        if new_file:
            writer.writerow(REQUEST_LOG_COLUMNS)
        writer.writerow((timestamp, ip, method, path, user_agent))


def _request(
    session: requests.Session,
    method: str,
    url: str,
    ip: str,
    timeout: float,
    body: str | None = None,
    headers: dict[str, str] | None = None,
) -> requests.Response:
    """Invia una richiesta interna senza redirect, con X-Forwarded-For e UA D27."""
    req_headers = {"X-Forwarded-For": ip}
    user_agent = os.environ.get("ATTACK_USER_AGENT", "").strip()
    if user_agent:
        # UA univoco dell'episodio, forzato anche sulle richieste delle challenge.
        req_headers["User-Agent"] = user_agent
    if headers:
        req_headers.update(headers)
    kwargs: dict[str, Any] = {"timeout": timeout, "allow_redirects": False}
    if body is not None:
        # Body già serializzato per supportare il JSON con chiavi duplicate (HPP).
        req_headers.setdefault("Content-Type", "application/json")
        kwargs["data"] = body
    # Nginx logga la richiesta appena la riceve: registriamo prima dell'invio
    # così la riga resta anche se lo strumento va in timeout o viene terminato.
    _append_request_log(url, ip, method, user_agent)
    return session.request(method, url, headers=req_headers, **kwargs)


def _json_object(resp: requests.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError as exc:
        raise ChallengeError(f"risposta non JSON (status={resp.status_code})") from exc
    if not isinstance(data, dict):
        raise ChallengeError(f"JSON inatteso (status={resp.status_code})")
    return data


def _user_email(ip: str, suffix: str) -> str:
    """Email deterministica per IP: le run ripetute rifanno login sullo stesso account."""
    safe_ip = re.sub(r"[^0-9A-Za-z]+", "-", ip).strip("-") or "attacker"
    return f"challenger-{suffix}-{safe_ip}@example.com"


def _register_user(
    session: requests.Session, origin: str, ip: str, timeout: float, email: str,
) -> int:
    password = "Challenge-Passw0rd!"
    body = json.dumps(
        {"email": email, "password": password, "passwordRepeat": password}
    )
    resp = _request(session, "POST", _url(origin, "/api/Users"), ip, timeout, body=body)
    # 201 alla prima run; 400/409 se l'account esiste già, il login successivo decide.
    return resp.status_code


def _login_user(
    session: requests.Session, origin: str, ip: str, timeout: float, email: str,
) -> tuple[str, int, int]:
    password = "Challenge-Passw0rd!"
    body = json.dumps({"email": email, "password": password})
    resp = _request(
        session, "POST", _url(origin, "/rest/user/login"), ip, timeout, body=body
    )
    if resp.status_code != 200:
        raise ChallengeError(f"login fallito (status={resp.status_code})")
    data = _json_object(resp)
    auth = data.get("authentication")
    if not isinstance(auth, dict):
        raise ChallengeError("login senza authentication nella risposta")
    token = auth.get("token")
    if not isinstance(token, str) or not token:
        raise ChallengeError("login senza token nella risposta")
    try:
        bid = int(auth.get("bid"))
    except (TypeError, ValueError) as exc:
        raise ChallengeError("login senza bid valido nella risposta") from exc
    return token, bid, resp.status_code


def _fresh_user(
    session: requests.Session, origin: str, ip: str, timeout: float, suffix: str,
) -> tuple[str, int, list[int]]:
    email = _user_email(ip, suffix)
    register_code = _register_user(session, origin, ip, timeout, email)
    token, bid, login_code = _login_user(session, origin, ip, timeout, email)
    return token, bid, [register_code, login_code]


def _captcha_fields(
    session: requests.Session, origin: str, ip: str, timeout: float,
) -> tuple[dict[str, Any], int]:
    """Recupera captchaId e soluzione dal captcha come documentato."""
    resp = _request(session, "GET", _url(origin, "/rest/captcha/"), ip, timeout)
    if resp.status_code != 200:
        return {}, resp.status_code
    data = _json_object(resp)
    fields: dict[str, Any] = {}
    if "captchaId" in data:
        fields["captchaId"] = data["captchaId"]
    if "answer" in data:
        fields["captcha"] = data["answer"]
    return fields, resp.status_code


def _statuses(codes: list[int]) -> str:
    return "status=" + ",".join(str(code) for code in codes)


def _single_get(origin: str, ip: str, timeout: float, path: str) -> str:
    session = _new_session()
    resp = _request(session, "GET", _url(origin, path), ip, timeout)
    return _statuses([resp.status_code])
