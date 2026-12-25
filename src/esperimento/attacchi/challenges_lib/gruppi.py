"""Dati dei 4 gruppi challenge: slug e funzione, nello stesso ordine del protocollo."""

from __future__ import annotations

from collections.abc import Callable

from .access import (
    _ch_access_all_orders,
    _ch_access_feedback_another_user,
    _ch_access_product_link,
    _ch_access_put_product_basket,
    _ch_access_redirect_bypass,
    _ch_access_view_basket,
)
from .auth import (
    _ch_auth_admin_default,
    _ch_auth_amy,
    _ch_auth_forge_jwt,
    _ch_auth_mc_safesearch,
    _ch_auth_reset_bender,
    _ch_auth_reset_jim,
)
from .config import (
    _ch_config_access_log,
    _ch_config_confidential_document,
    _ch_config_developer_backup,
    _ch_config_language_file,
    _ch_config_metrics,
    _ch_config_unhandled_error,
)
from .injection import (
    _ch_injection_reviews_nosql,
    _ch_injection_sqli_login,
    _ch_injection_sqli_schema,
    _ch_injection_sqli_users,
    _ch_injection_xss_client_bypass,
    _ch_injection_xss_server_bypass,
)
from .trasporto import ChallengeError

ChallengeFn = Callable[[str, str, float], str]

# Ogni gruppo mappa le challenge alla categoria OWASP coerente con campagna.py.
GROUPS: dict[str, tuple[tuple[str, ChallengeFn], ...]] = {
    "config": (
        ("confidential-document", _ch_config_confidential_document),
        ("metrics", _ch_config_metrics),
        ("unhandled-error", _ch_config_unhandled_error),
        ("developer-backup", _ch_config_developer_backup),
        ("language-file", _ch_config_language_file),
        ("access-log", _ch_config_access_log),
    ),
    "access": (
        ("product-link", _ch_access_product_link),
        ("feedback-another-user", _ch_access_feedback_another_user),
        ("all-orders", _ch_access_all_orders),
        ("view-basket", _ch_access_view_basket),
        ("put-product-other-basket", _ch_access_put_product_basket),
        ("redirect-bypass", _ch_access_redirect_bypass),
    ),
    "auth": (
        ("admin-default-credentials", _ch_auth_admin_default),
        ("mc-safesearch-credentials", _ch_auth_mc_safesearch),
        ("amy-credentials", _ch_auth_amy),
        ("reset-jim-password", _ch_auth_reset_jim),
        ("reset-bender-password", _ch_auth_reset_bender),
        ("forge-unsigned-jwt", _ch_auth_forge_jwt),
    ),
    "injection": (
        ("sqli-users-union", _ch_injection_sqli_users),
        ("sqli-schema-union", _ch_injection_sqli_schema),
        ("sqli-admin-login", _ch_injection_sqli_login),
        ("persisted-xss-client-bypass", _ch_injection_xss_client_bypass),
        ("persisted-xss-server-bypass", _ch_injection_xss_server_bypass),
        ("update-reviews-nosql", _ch_injection_reviews_nosql),
    ),
}


def _group_entries(
    group: str, slug: str | None = None,
) -> tuple[tuple[str, ChallengeFn], ...]:
    """Restituisce tutte le challenge del gruppo o solo lo slug richiesto."""
    entries = GROUPS[group]
    if slug is None:
        return entries
    selected = tuple(item for item in entries if item[0] == slug)
    if not selected:
        known = ", ".join(name for name, _ in entries)
        raise ChallengeError(
            f"challenge sconosciuta {slug!r} nel gruppo {group} (ammesse: {known})"
        )
    return selected
