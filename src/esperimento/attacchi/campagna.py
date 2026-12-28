#!/usr/bin/env python3
"""Campagna di attacco D25–D30 dal container `attacker`.

Quattro modalità, scelte da `ATTACK_MODE`:
- `matrice`: 4 famiglie × 3 difficoltà × 3 episodi = 36 episodi per ciclo,
  con leve D25 (path noto/nuovo, payload evidente/codificato, burst/moderato/
  low-and-slow, storia benigna o IP Locust condiviso).
- `challenge`: le 24 challenge Juice Shop.
- `generalizzazione`: i 72 episodi gobuster della wordlist generale.
- `completa` (run finale `test`): 4 fasi consecutive con 72 gobuster,
  24 challenge e cicli pieni della matrice fino alla deadline.

Ogni richiesta punta esclusivamente a `TARGET_URL` sulla rete interna e invia
`X-Forwarded-For` e l'UA univoco dell'episodio `cyberai-attack/<run>/<id>`.
`registro_attacchi_<run>.csv` e `registro_richieste_<run>.csv` sono scritti
in UTC con le colonne esatte del protocollo; la storia benigna non entra nel
registro richieste. L'implementazione vive in `campagna_lib/`.
"""

from __future__ import annotations

if __package__:
    from .campagna_lib import piano
else:  # pragma: no cover - script piatto in /opt/campagna/campagna.py
    from campagna_lib import piano


def main() -> None:
    """Esegue la campagna come da CLI (`python /opt/campagna/campagna.py`)."""
    piano.main()


if __name__ == "__main__":
    main()
