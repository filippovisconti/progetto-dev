"""Catalogo, termini di ricerca e helper di navigazione per OWASP Juice Shop."""

from __future__ import annotations

import random
from urllib.parse import quote

# Termini comuni del catalogo Juice Shop per ricerche normali.
SEARCH_TERMS = (
    "apple",
    "juice",
    "orange",
    "banana",
    "strawberry",
    "lemon",
    "waffle",
    "pear",
    "raspberry",
    "chocolate",
)
# Ricerche senza risultati ma con testo plausibile: l'utente distratto sbaglia i termini.
GIBBERISH_TERMS = ("asdgfh", "juicee", "applee", "qwerty", "xyzzy")
# Pagine pubbliche che l'utente distratto apre e poi ripete avanti/indietro.
BROWSABLE_PAGES = ("/", "/api/Products", "/rest/tags")
# Un id inesistente di /api/Products produce un vero 404: Juice Shop serve l'app
# Angular con 200 su path sconosciuti, quindi non basta inventare un URL.
NOT_FOUND_PATH = "/api/Products/nonexistent"


def search_path(term: str) -> str:
    """Percorso di ricerca del catalogo per il termine indicato (quoting URL)."""
    return f"/rest/products/search?q={quote(term)}"


def pick_product_id(
    products: list[int],
    rng: random.Random,
    exclude: set[int] | None = None,
    allowed: set[int] | None = None,
) -> int | None:
    """Sceglie un id prodotto tra quelli caricati, escludendo/limitando se richiesto."""
    candidates = [
        product_id
        for product_id in products
        if (exclude is None or product_id not in exclude)
        and (allowed is None or product_id in allowed)
    ]
    if not candidates:
        return None
    return rng.choice(candidates)
