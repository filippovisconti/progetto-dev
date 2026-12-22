#!/usr/bin/env python3
"""Challenge OWASP Juice Shop risolvibili solo lato server via HTTP.

Ogni richiesta usa esclusivamente l'origine dell'URL ricevuto (rete Docker
interna), non segue redirect e invia `X-Forwarded-For` con l'IP attaccante.
Il timeout per richiesta arriva da `CHALLENGE_TIMEOUT_SEC` in `config.env`.
L'implementazione vive in `challenges_lib/`; qui restano le API pubbliche usate
da `campagna_lib`, `varianti` e dallo script piatto nel container attacker.
"""

from __future__ import annotations

import sys

if __package__:
    from .challenges_lib.gruppi import GROUPS
    from .challenges_lib.runner import main
else:  # pragma: no cover - script/modulo piatto in /opt/campagna
    from challenges_lib.gruppi import GROUPS  # type: ignore[no-redef]
    from challenges_lib.runner import main  # type: ignore[no-redef]

__all__ = ["GROUPS", "main"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
