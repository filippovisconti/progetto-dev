"""Episodi deterministici della generalizzazione gobuster (run di conferma)."""

from __future__ import annotations

from .modello import Episodio


def _generalization_episodes(run: str, count: int) -> list[Episodio]:
    """Genera `count` episodi gobuster distinti solo per id_episodio.

    La run di conferma misura i rilevatori su richieste gobuster con una
    wordlist diversa da quella della matrice: tutti gli episodi usano famiglia
    scanning-rate (OWASP A02:2025 Security Misconfiguration), difficolta media,
    path root e storia benigna, senza richieste del generatore HTTP perche il
    traffico arriva dallo strumento reale via wrapper.
    """
    return [
        Episodio(
            id_episodio=f"{run}-gobuster-{index:02d}",
            famiglia="scanning-rate",
            difficolta="media",
            tipo_attacco="scanning-gobuster",
            strumento="gobuster",
            runner="gobuster.sh",
            path="/",
            method="GET",
            richieste=0,
            slow=False,
            history=True,
            shared_ip=False,
            variazioni=(),
        )
        for index in range(1, count + 1)
    ]
