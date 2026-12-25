"""Bootstrap del package locale della campagna, usabile anche nel container.

Nel repo il package è `src.esperimento.attacchi.campagna_lib`; nel container attacker
la directory `src/esperimento/attacchi/` è copiata in `/opt/campagna/`, quindi
`challenges` e `varianti` sono moduli di primo livello accanto a `campagna.py`.
"""

from __future__ import annotations

try:  # import come package src.esperimento.attacchi.campagna_lib (host/test)
    from .. import challenges as challenges
    from .. import varianti as varianti
except ImportError:  # pragma: no cover - moduli piatti nel container attacker
    import challenges as challenges  # type: ignore[no-redef]
    import varianti as varianti  # type: ignore[no-redef]
