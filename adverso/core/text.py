"""Texto ajeno: todo lo que viene del modelo, del objetivo o de la red es hostil.

Una secuencia de escape en un banner o en un argumento puede borrar líneas de la
terminal (y con ellas parte de la pregunta de aprobación), cambiar el título o
disfrazar texto con marcas bidireccionales. `clean` lo deja visible e inofensivo.
"""

from __future__ import annotations

from typing import Any

# C0, DEL y C1 (0x9b es un CSI de un solo byte), y los controles bidireccionales
# e invisibles con los que se puede mostrar una cosa y ejecutar otra.
_CONTROL = {*range(0x20), *range(0x7F, 0xA0)}
_INVISIBLE = {0x00AD, 0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029, 0x2060, 0xFEFF,
              *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
_TABLE = {c: f"\\x{c:02x}" for c in _CONTROL} | {c: f"\\u{c:04x}" for c in _INVISIBLE}
_TABLE_MULTILINE = {k: v for k, v in _TABLE.items() if k not in (0x09, 0x0A)} | {0x0D: ""}


def has_control(text: str) -> bool:
    """¿Lleva caracteres de control o invisibles? (los argumentos no deben llevarlos)."""
    return any(ord(c) in _TABLE for c in text)


def clean(value: Any, limit: int | None = None) -> str:
    """Una sola línea, sin controles; con `limit`, recortada con «…»."""
    s = str(value).translate(_TABLE)
    return s if limit is None or len(s) <= limit else s[: max(limit - 1, 0)] + "…"


def clean_block(value: Any) -> str:
    """Como `clean`, pero conserva saltos de línea y tabuladores (informes)."""
    return str(value).translate(_TABLE_MULTILINE)
