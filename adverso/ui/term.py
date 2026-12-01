"""Estilo de terminal: color ANSI, reglas, medidores y tablas. Sin dependencias.

Color solo si la salida es una terminal (y sin NO_COLOR ni TERM=dumb): al canalizar
a un archivo sale texto limpio. Solo símbolos de ancho simple, para no desalinear.
Todo texto ajeno entra por `clean` (ver core.text).
"""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import Any, Iterable, TextIO

from ..core.models import ThreatTier
from ..core.text import clean

RED, DIM, BOLD = "38;5;196", "38;5;244", "1"
TIER_STYLE = {"CALMA": DIM, "SOSPECHA": "38;5;80", "ALERTA": "38;5;214", "CAUTELA": "1;38;5;196",
              "EMERGENCIA": "1;97;48;5;160"}
METER_FULL, METER_EMPTY = "█", "░"


def colored(stream: TextIO | None = None) -> bool:
    s = stream or sys.stdout
    return s.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def width(stream: TextIO | None = None, default: int = 80) -> int:
    try:
        return os.get_terminal_size((stream or sys.stdout).fileno()).columns
    except (OSError, ValueError, AttributeError):
        return default


def paint(text: str, style: str, on: bool) -> str:
    return f"\033[{style}m{text}\033[0m" if on and style and text else text


def meter(score: int, cells: int = 10) -> str:
    full = round(max(0, min(100, score)) * cells / 100)
    return METER_FULL * full + METER_EMPTY * (cells - full)


def threat(score: int, on: bool, cells: int = 10) -> str:
    """Medidor + puntuación + nivel, del color del nivel."""
    tier = ThreatTier.of(score).label
    bar = paint(meter(score, cells), TIER_STYLE[tier].replace("97;48", "38"), on)
    return f"{bar} {score:>3} {paint(f'{tier:<10}', TIER_STYLE[tier], on)}"


def rule(title: str, right: str = "", on: bool = False, cols: int = 78) -> str:
    """── TÍTULO ───────────────────────────── derecha"""
    fill = "─" * max(3, cols - len(title) - len(right) - 5 - bool(right))
    return f"{paint('──', RED, on)} {paint(title, BOLD, on)} {paint(fill, DIM, on)}" + (f" {right}" if right else "")


def fields(rows: Iterable[tuple[str, str]], on: bool, pad: int = 10) -> list[str]:
    """Pares «etiqueta  valor» alineados."""
    return [f"  {paint(f'{k:<{pad}}', DIM, on)} {v}" for k, v in rows]


def mark(state: str, on: bool) -> str:
    """Marca de estado al estilo del arranque de un sistema: [ ok ], [ -- ], [fail]."""
    text, style = {"ok": (" ok ", "38;5;78"), "off": (" -- ", DIM), "fail": ("fail", RED)}[state]
    return f"[{paint(text, style, on)}]"


def args_line(args: Any, limit: int = 160) -> str:
    """Argumentos de una herramienta como clave=valor, no como JSON."""
    if not isinstance(args, dict):
        return clean(args, limit)
    return clean(" ".join(f"{k}={v}" for k, v in args.items()), limit)


class Status:
    """Línea viva «modelo · 12s» mientras se espera. Solo en terminal; se borra sola.

    Cualquier salida debe pasar por `say`, que la quita antes de escribir; `paused()`
    la detiene mientras se pregunta al operador.
    """

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream
        self._lock = threading.RLock()
        self._stop: threading.Event | None = None
        self._paused = 0
        self._drawn = False
        self._label, self._began = "", 0.0

    @property
    def stream(self) -> TextIO:
        return self._stream or sys.stderr  # se resuelve al usarlo: stderr puede redirigirse

    def label(self, text: str) -> None:
        """Cambia qué se está esperando y pone el reloj a cero."""
        with self._lock:
            self._label, self._began = text, time.monotonic()

    def start(self, label: str) -> None:
        if not colored(self.stream) or self._stop is not None:
            return
        self.label(label)
        stop = self._stop = threading.Event()

        def loop() -> None:
            while not stop.wait(1.0):
                with self._lock:
                    if stop.is_set() or self._paused:
                        continue
                    secs = int(time.monotonic() - self._began)
                    line = clean(f"{self._label} · {secs // 60}:{secs % 60:02d}", max(10, width(self.stream) - 4))
                    self.stream.write(f"\r\033[K  {paint(line, DIM, True)}")
                    self.stream.flush()
                    self._drawn = True

        threading.Thread(target=loop, name="estado", daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            if self._stop is not None:
                self._stop.set()
                self._stop = None
            self._erase()

    def _erase(self) -> None:
        if self._drawn:
            self.stream.write("\r\033[K")
            self.stream.flush()
            self._drawn = False

    def say(self, text: str, end: str = "\n") -> None:
        with self._lock:
            self._erase()
            print(text, file=self.stream, end=end, flush=True)

    def __enter__(self) -> "Status":  # pausa mientras se pregunta al operador
        with self._lock:
            self._paused += 1
            self._erase()
        return self

    def __exit__(self, *exc: Any) -> None:
        with self._lock:
            self._paused -= 1


STATUS = Status()
