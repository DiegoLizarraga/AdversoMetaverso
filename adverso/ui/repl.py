"""Sesión interactiva: texto libre = tarea para el agente; `/comando` = control directo."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

from ..agents.base import Runner
from ..core.store import Store
from ..core.text import clean, clean_block
from ..reports.card import render_markdown
from ..tools.executor import Executor
from . import views
from .cli import DEFAULT_MODEL, build_agent, build_executor, run_task
from .term import RED, colored, fields, rule, width

HELP = """Texto libre = tarea para el agente ("reconoce 192.168.56.10", "OSINT de example.com").
Comandos (tab completa, flechas = historial, Ctrl+C corta la tarea):
  /palacios            Palacios conocidos y su rango
  /sombras [ip]        hallazgos (de un Palacio o todos), por gravedad
  /informe [archivo]   informe Markdown (a pantalla o a archivo)
  /alcance             objetivos autorizados
  /herramientas        herramientas disponibles (pasivas / activas / intrusivas)
  /auditoria [n]       últimas n entradas de auditoría (por defecto 10)
  /olvida [ip]         borra un Palacio (o todos con /olvida todo)
  /ayuda               esta ayuda
  /salir"""
COMMANDS = ("/palacios", "/sombras", "/informe", "/alcance", "/herramientas", "/auditoria", "/olvida", "/ayuda", "/salir")


class Repl:
    def __init__(self, agent: Runner, executor: Executor, store: Store, audit_path: str | Path,
                 out: Callable[[str], None] = print, color: bool = False, cols: int | None = None) -> None:
        self.agent, self.executor, self.store = agent, executor, store
        self.audit_path = Path(audit_path)
        self.out = out
        self.color, self.cols = color, cols

    def handle(self, line: str) -> bool:
        """Procesa una línea. Devuelve False cuando hay que salir."""
        line = line.strip()
        if not line:
            return True
        if not line.startswith("/"):
            self.out(clean_block(run_task(self.agent, line).final))
            return True
        cmd, _, arg = line[1:].partition(" ")
        arg = arg.strip()
        self.store.reload()  # el monitor o el agente pueden haber escrito desde otro proceso
        fn = getattr(self, f"cmd_{cmd.lower()}", None)
        if cmd.lower() in ("salir", "exit", "quit"):
            return False
        if fn is None:
            self.out(f"Comando desconocido: /{clean(cmd, 40)}. Prueba /ayuda.")
        else:
            fn(arg)
        return True

    def _lines(self, lines: list[str]) -> None:
        self.out("\n".join(lines))

    def cmd_ayuda(self, arg: str) -> None:
        self.out(HELP)

    def cmd_palacios(self, arg: str) -> None:
        self._lines(views.palaces(self.store, self.color, self.cols))

    def cmd_sombras(self, arg: str) -> None:
        if arg and arg not in self.store.palaces:
            return self.out(f"No conozco el Palacio {clean(arg)!r}.")
        items = [self.store.palaces[arg]] if arg else list(self.store.palaces.values())
        self._lines(views.shadows(items, self.color, self.cols) or ["Sin Palacios todavía."])

    def cmd_informe(self, arg: str) -> None:
        text = render_markdown(self.store)
        if arg:
            Path(arg).write_text(text, encoding="utf8")
            self.out(f"Informe escrito en {arg}")
        else:
            self.out(text)

    def cmd_alcance(self, arg: str) -> None:
        s = self.executor.scope
        entries = [str(n) for n in s.networks] + sorted(s.hosts) + [f"*.{w}" for w in sorted(s.wildcards)]
        if not entries:
            return self.out("Alcance vacío: no se puede tocar nada.")
        self._lines([rule("ALCANCE", str(len(entries)), self.color), *(f"  {clean(e)}" for e in entries)])

    def cmd_herramientas(self, arg: str) -> None:
        self._lines(views.tools(list(self.executor.tools.values()), self.color, self.cols))

    def cmd_auditoria(self, arg: str) -> None:
        n = int(arg) if arg.isdigit() else 10
        if not self.audit_path.exists():
            return self.out("Sin auditoría todavía.")
        last = self.audit_path.read_text(encoding="utf8").splitlines()[-n:]
        self._lines(views.audit(last, self.color, self.cols))

    def cmd_olvida(self, arg: str) -> None:
        with self.store.transaction():
            if arg == "todo":
                self.store.palaces.clear()
            elif self.store.palaces.pop(arg, None) is None:
                return self.out("Uso: /olvida <ip|dominio> o /olvida todo")
        self.out("Hecho.")


def banner(a: Any, repl: Repl) -> list[str]:
    """Cabecera de la sesión: con qué se trabaja, en cuatro líneas."""
    s = repl.executor.scope
    found = sum(len(p["findings"]) for p in repl.store.palaces.values())
    kinds = [views.tool_kind(t) for t in repl.executor.tools.values()]
    return [
        rule("ADVERSO · METAVERSO", "/ayuda", repl.color, min(repl.cols or 78, 78)),
        *fields([
            ("agente", clean(f"{a.backend} · {a.model or DEFAULT_MODEL}")),
            ("alcance", clean(f"{a.scope} · redes: {len(s.networks)}, nombres: {len(s.hosts) + len(s.wildcards)}")),
            ("estado", clean(f"{a.state} · palacios: {len(repl.store.palaces)}, sombras: {found}")),
            ("equipo", clean(a.tools) + " · " f"{kinds.count('pasiva')} pasivas, {kinds.count('activa')} activas, "
                       f"{kinds.count('intrusiva')} intrusivas"),
        ], repl.color),
    ]


def _line_editing() -> None:
    """Historial con las flechas y tabulador para los /comandos (si hay readline)."""
    try:
        import readline
    except ImportError:
        return

    def complete(text: str, state: int) -> str | None:
        hits = [c for c in COMMANDS if c.startswith(text)] if text.startswith("/") else []
        return hits[state] if state < len(hits) else None

    readline.set_completer(complete)
    readline.set_completer_delims(" ")
    readline.parse_and_bind("tab: complete")


def _prompt(on: bool) -> str:
    if not on:
        return "\nadverso › "
    # \x01 y \x02 acotan lo que no ocupa ancho: sin ellos readline descuadra la línea.
    return f"\n\x01\033[1;{RED}m\x02adverso\x01\033[0m\x02 › "


def run_chat(a: Any) -> int:
    from ..scope.guard import Scope

    try:
        scope = Scope.load(a.scope)
    except FileNotFoundError:
        print(f"No existe {a.scope}. Copia scope.example.toml y declara tus objetivos autorizados.")
        return 2
    executor = build_executor(a, scope)
    repl = Repl(build_agent(a, executor), executor, executor.store, a.audit,
                color=colored(), cols=width() if sys.stdout.isatty() else None)
    print("\n".join(banner(a, repl)))
    _line_editing()
    while True:
        try:
            line = input(_prompt(repl.color))
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        try:
            if not repl.handle(line):
                return 0
        except KeyboardInterrupt:  # Ctrl+C corta la tarea, no la sesión
            print("\n  interrumpido")
