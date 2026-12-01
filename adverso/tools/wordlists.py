"""Diccionarios: el modelo elige uno, pero no cualquier fichero del disco.

Un diccionario se envía línea a línea al objetivo: aceptar cualquier ruta permitiría
mandarle `/etc/shadow` o una clave privada. Solo valen los directorios de
diccionarios del sistema y los que el operador añada en `ADVERSO_WORDLISTS`
(separados por `:`). Se comparan rutas reales, sin enlaces simbólicos de por medio.
"""

from __future__ import annotations

import os
from typing import Any

from .base import ToolError

DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
ROOTS = ("/usr/share/wordlists", "/usr/share/dirb", "/usr/share/dirbuster", "/usr/share/seclists")


def roots() -> list[str]:
    extra = [r for r in os.environ.get("ADVERSO_WORDLISTS", "").split(os.pathsep) if r]
    return [os.path.realpath(r) for r in (*ROOTS, *extra)]


def resolve(args: dict[str, Any], key: str = "wordlist") -> str:
    """Ruta real del diccionario pedido (o el de serie), si está en un directorio permitido."""
    asked = args.get(key) or DEFAULT_WORDLIST
    real = os.path.realpath(asked)
    if not any(real.startswith(root + os.sep) for root in roots()):
        raise ToolError(f"diccionario no permitido: {asked} (usa uno de {', '.join(ROOTS)})")
    if not os.path.isfile(real):
        raise ToolError(f"diccionario no encontrado: {asked}")
    return real
