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
    "apple juice",
    "orange juice",
    "kevins smoothie",
    "green smoothie",
    "fruit press",
    "melon",
    "grape",
    "kiwi",
    "mango",
    "pineapple",
    "blueberry",
    "cherry",
    "coconut",
    "ginger",
    "guava",
    "peach",
    "watermelon",
    "cranberry",
    "pomegranate",
    "litchi",
    "papaya",
    "avocado",
    "smoothie",
    "protein shake",
    "iced coffee",
    "espresso",
    "vanilla",
    "honey",
    "almond milk",
)
# Ricerche senza risultati ma con testo plausibile: l'utente distratto sbaglia i termini.
GIBBERISH_TERMS = (
    "asdgfh",
    "juicee",
    "applee",
    "qwerty",
    "xyzzy",
    "oragne",
    "bananna",
    "strwberry",
    "lemonn",
    "chocolatte",
    "wafle",
    "rasberry",
    "pinapple",
    "bluebery",
    "guva",
    "peahc",
    "watermellon",
    "cranbery",
    "smoothy",
    "espressoo",
    "vanila",
    "almondmilk",
    "pomegrante",
    "lizchi",
    "avacado",
)
# Risorse pubbliche statiche e pagine sicure che un browser apre di routine.
STATIC_PATHS = (
    "/favicon.ico",
    "/robots.txt",
    "/assets/i18n/en.json",
)
# Pagine pubbliche che l'utente distratto apre e poi ripete avanti/indietro.
BROWSABLE_PAGES = ("/", "/api/Products", "/rest/tags", *STATIC_PATHS)
# Un id inesistente di /api/Products produce un vero 404: Juice Shop serve l'app
# Angular con 200 su path sconosciuti, quindi non basta inventare un URL.
NOT_FOUND_PATH = "/api/Products/nonexistent"
# Commenti benigni per i feedback pubblici (mai payload d'attacco).
FEEDBACK_COMMENTS = (
    "Great juice selection",
    "Fast delivery and fresh products",
    "Good value for the price",
    "Nice packaging",
    "Will order again",
    "The smoothie was tasty",
)


def search_path(term: str, nonce: int | None = None) -> str:
    """Percorso di ricerca del catalogo per il termine indicato (quoting URL)."""
    path = f"/rest/products/search?q={quote(term)}"
    if nonce is not None:
        # Parametro cache-buster realistico: evita query identiche ripetute.
        path += f"&_={nonce}"
    return path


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
