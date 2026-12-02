"""CLI: recon y chat (agente), monitor, tui, palaces, report, doctor, mcp."""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import signal
import sys
import urllib.request
from typing import Any

from ..agents.base import Agent, AgentResult, Event, Runner
from ..agents.ollama import DEFAULT_URL as OLLAMA_URL, OllamaClient
from ..agents.openai_compat import DEFAULT_KEY_ENV, DEFAULT_URL as OPENAI_URL, OpenAICompatClient
from ..core.store import Store
from ..core.text import clean, clean_block
from ..reports.card import render_markdown
from ..scope.audit import AuditLog
from ..scope.guard import Scope
from ..tools.base import Tool
from ..tools.executor import TOOLSETS, Executor, default_tools, select_tools
from ..tools.wordlists import DEFAULT_WORDLIST
from . import views
from .term import BOLD, DIM, STATUS, colored, fields, mark, paint, rule, width

APPROVAL_TIMEOUT = 60


def ask_operator(tool: Tool, target: str, cmd: list[str], timeout: float = APPROVAL_TIMEOUT) -> bool:
    """Confirmación humana en terminal. Sin respuesta en `timeout` s: DENEGADA.

    Se aprueba lo que se ve: la orden sale entrecomillada como en un shell y sin
    caracteres de control, y se descarta lo tecleado antes de la pregunta.
    """
    import select
    import shlex

    on, cols = colored(sys.stderr), width(sys.stderr)
    with STATUS:  # la línea de estado no pisa la pregunta
        title = "ACCIÓN INTRUSIVA" if tool.intrusive else "CONSULTA FUERA DEL ALCANCE Y DE LA TAREA"
        STATUS.say("\n" + rule(title, "", on, min(cols, 78)))
        order = shlex.join(clean(c) for c in cmd)
        for line in fields([("herramienta", clean(tool.name)), ("objetivo", clean(target)),
                            ("orden", paint(order, BOLD, on))], on, 11):
            STATUS.say(line)
        if not sys.stdin.isatty():
            STATUS.say("  sin terminal interactiva: denegada")
            return False
        _drop_typeahead()
        STATUS.say(f"  ¿aprobar? [s/N] ({int(timeout)} s, sin respuesta = no) › ", end="")
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        if not ready:
            STATUS.say("\n  tiempo agotado: denegada")
            return False
        return sys.stdin.readline().strip().lower() in ("s", "si", "sí", "y", "yes")


def _drop_typeahead() -> None:
    """Una «s» tecleada antes de la pregunta no puede aprobarla."""
    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:  # sin terminal de verdad (tests): nada que descartar
        pass


def show(ev: Event) -> None:
    """Pasos del agente en stderr, una línea por paso."""
    cols = width(sys.stderr) if sys.stderr.isatty() else None
    line = views.agent_event(ev.kind, ev.data, colored(sys.stderr), cols)
    if line is not None:
        STATUS.say(line)
    if ev.kind == "tool_call":
        STATUS.label(f"ejecutando {ev.data.get('name')}")
    elif ev.kind == "tool_result":
        STATUS.label("modelo")


def run_task(agent: Runner, task: str) -> AgentResult:
    """Ejecuta una tarea con la línea de estado (tiempo transcurrido) a la vista."""
    STATUS.start("modelo")
    try:
        return agent.run(task)
    finally:
        STATUS.stop()


BACKENDS = ("ollama", "openai", "opencode")
DEFAULT_MODEL = "qwen3:8b"
TOOLS_HELP = (f"equipo: todas, {', '.join(TOOLSETS)}, o nombres separados por comas. Menos herramientas = "
              "prompt más corto: se nota mucho en CPU")


def add_agent_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--scope", default="scope.toml")
    p.add_argument("--state", default="adverso.json", help="JSON de persistencia (Palacios y Sombras)")
    p.add_argument("--audit", default="audit.log")
    p.add_argument("--backend", choices=BACKENDS, default="ollama",
                   help="ollama: API nativa | openai: cualquier /v1/chat/completions | opencode: el agente opencode")
    p.add_argument("--model", default=None,
                   help=f"por defecto {DEFAULT_MODEL}; con opencode, proveedor/modelo (sin proveedor = ollama/)")
    p.add_argument("--url", "--ollama-url", dest="url", default=None,
                   help=f"URL del modelo (ollama: {OLLAMA_URL}; openai: {OPENAI_URL})")
    p.add_argument("--api-key-env", default=DEFAULT_KEY_ENV,
                   help="variable de entorno con la clave de la API (solo --backend openai)")
    p.add_argument("--text-tools", action="store_true",
                   help="protocolo JSON en texto, para modelos sin tool calling (ollama/openai)")
    p.add_argument("--tools", default="todas", help=TOOLS_HELP)
    p.add_argument("--max-steps", type=int, default=10)
    p.add_argument("--timeout", type=float, default=600, help="segundos por respuesta del modelo")


def build_agent(a: argparse.Namespace, executor: Executor, on_event=show) -> Runner:
    """Construye el agente pedido. Todos comparten el mismo `Executor` y garantías."""
    if a.backend == "opencode":
        from ..agents.opencode import OpencodeAgent
        model = a.model or DEFAULT_MODEL
        return OpencodeAgent(
            model=model if "/" in model else f"ollama/{model}",
            ollama_url=a.url or OLLAMA_URL,
            scope_path=a.scope, audit_path=a.audit, state_path=a.state,
            confirm=executor.confirm, store=executor.store,
            max_steps=a.max_steps, timeout=a.timeout * a.max_steps, response_timeout=a.timeout, on_event=on_event,
            tools=a.tools,
        )
    if a.backend == "openai":
        if not a.model:
            raise SystemExit("--backend openai necesita --model (el nombre que espera el servidor)")
        client: Any = OpenAICompatClient.from_env(a.model, a.url or OPENAI_URL, a.api_key_env,
                                                  timeout=a.timeout, native_tools=not a.text_tools)
    else:
        client = OllamaClient(a.model or DEFAULT_MODEL, a.url or OLLAMA_URL, timeout=a.timeout,
                              native_tools=False if a.text_tools else None)
    return Agent(client, executor, max_steps=a.max_steps, on_event=on_event)


def build_executor(a: argparse.Namespace, scope: Scope) -> Executor:
    try:
        tools = select_tools(a.tools)
    except ValueError as e:
        raise SystemExit(f"--tools: {e}")
    return Executor(scope, AuditLog(a.audit), confirm=ask_operator, tools=tools, store=Store(a.state))


def _reachable(url: str, headers: dict[str, str] | None = None) -> bool:
    try:
        urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=3).close()
        return True
    except Exception:
        return False


def doctor(a: argparse.Namespace) -> int:
    """Diagnóstico: qué falta para operar. Devuelve 0 si todo lo necesario está."""
    ok, on = True, colored()

    def line(good: bool, what: str, required: bool = True) -> None:
        nonlocal ok
        print(f"  {mark('ok' if good else ('fail' if required else 'off'), on)} {what}")
        ok &= good or not required

    print(rule("HERRAMIENTAS", "", on))
    for t in default_tools().values():
        line(shutil.which(t.binary) is not None, f"{t.binary:<13} {paint(views.tool_kind(t), DIM, on)}", required=False)
    line(os.path.isfile(DEFAULT_WORDLIST), f"diccionario {DEFAULT_WORDLIST}", required=False)
    print(rule("ENTORNO", "", on))
    line(importlib.util.find_spec("textual") is not None, "textual (adverso tui)", required=False)
    line(hasattr(os, "geteuid") and os.geteuid() == 0, "root (captura en vivo, masscan, tshark)", required=False)
    line(os.path.isfile(a.scope), f"alcance {a.scope}")
    print(rule("AGENTE", a.backend, on))
    if a.backend == "openai":
        url = (a.url or OPENAI_URL).rstrip("/")
        key = os.environ.get(a.api_key_env)
        line(_reachable(url + "/models", {"Authorization": f"Bearer {key}"} if key else None), f"API OpenAI en {url}")
    else:
        url = (a.url or OLLAMA_URL).rstrip("/")
        line(_reachable(url + "/api/tags"), f"Ollama en {url}")
    if a.backend == "opencode":
        line(shutil.which("opencode") is not None, "opencode en el PATH")
    return 0 if ok else 1


def add_monitor_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--iface", help="interfaz a escuchar (por defecto, todas)")
    p.add_argument("--pcap", help="lee una captura (pcap/pcapng) en vez de escuchar")
    p.add_argument("--state", default="adverso.json")
    p.add_argument("--audit", default="audit.log")
    p.add_argument("--min-score", type=int, default=40,
                   help="puntuación mínima para guardar una Sombra; el resto solo se muestra (por defecto 40)")


def run_monitor(a: argparse.Namespace) -> int:
    """`adverso monitor`: escucha (o lee una captura) y deja Palacios y Sombras en el Store."""
    from ..monitor.core import Monitor, pcap_frames
    from ..monitor.live import CaptureError, capture
    from ..monitor.pcap import PcapError
    from ..monitor.procs import ProcessResolver

    on = colored()
    audit = AuditLog(a.audit)
    on_event = None if a.quiet else (lambda ev: print(views.dns_event(ev, on), flush=True))
    mon = Monitor(Store(a.state), min_score=a.min_score, on_event=on_event,
                  resolver=None if a.pcap else ProcessResolver())
    source = a.pcap or a.iface or "todas"
    audit.record("monitor_start", source=source, pcap=bool(a.pcap), min_score=a.min_score)

    def on_term(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt  # kill/docker stop/systemd: parar como con Ctrl+C, sin perder lo pendiente

    previous = signal.signal(signal.SIGTERM, on_term)
    try:
        frames = pcap_frames(a.pcap) if a.pcap else capture(a.iface)
        if not a.pcap:
            print(f"Escuchando DNS en {source}. Ctrl+C para parar.", file=sys.stderr)
        mon.run(frames)
    except (CaptureError, PcapError, OSError) as e:
        print(f"monitor: {e}", file=sys.stderr)
        audit.record("monitor_error", source=source, error=str(e))
        return 2
    except KeyboardInterrupt:
        mon.flush()
    finally:
        signal.signal(signal.SIGTERM, previous)
        st = mon.stats
        audit.record("monitor_stop", source=source, queries=st.queries, saved=st.saved, new_shadows=st.new_shadows)
    st = mon.stats
    print(f"{st.queries} consultas ({st.duplicates} duplicadas), {st.saved} Sombras actualizadas, "
          f"{st.new_shadows} nuevas en {a.state}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="adverso")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("recon", help="reconocimiento guiado por un agente")
    r.add_argument("task", help='ej. "Reconoce 192.168.56.10 y dime qué servicios expone"')
    add_agent_args(r)
    for name, helptext in (("palaces", "lista los Palacios conocidos"), ("report", "genera el informe en Markdown")):
        q = sub.add_parser(name, help=helptext)
        q.add_argument("--state", default="adverso.json")
        if name == "report":
            q.add_argument("--out", help="archivo de salida (por defecto, stdout)")
    c = sub.add_parser("chat", help="sesión interactiva: tareas para el agente y comandos /")
    add_agent_args(c)
    d = sub.add_parser("doctor", help="comprueba herramientas, alcance y modelo")
    add_agent_args(d)
    m = sub.add_parser("mcp", help="servidor MCP (stdio) con las herramientas, para opencode u otro cliente")
    m.add_argument("--scope", default="scope.toml")
    m.add_argument("--state", default="adverso.json")
    m.add_argument("--audit", default="audit.log")
    m.add_argument("--bridge", default=None, help="socket del proceso padre para aprobaciones y eventos")
    m.add_argument("--tools", default="todas", help=TOOLS_HELP)
    m.add_argument("--task-names", default="", help="dominios/IP de la tarea: las pasivas los consultan sin preguntar")
    m.add_argument("--max-calls", type=int, default=30, help="presupuesto de llamadas por sesión")
    w = sub.add_parser("monitor", help="monitor pasivo de DNS: quién pregunta por qué Sombras (root para escuchar)")
    add_monitor_args(w)
    w.add_argument("--quiet", action="store_true", help="no mostrar cada consulta, solo el resumen")
    t = sub.add_parser("tui", help="Palacios y Sombras en vivo (Textual)")
    t.add_argument("--state", default="adverso.json")
    t.add_argument("--audit", default="audit.log")
    t.add_argument("--monitor", action="store_true", help="captura DNS en vivo desde la TUI (root)")
    t.add_argument("--iface", help="interfaz para --monitor (por defecto, todas)")
    t.add_argument("--pcap", help="reproduce una captura en la TUI")
    t.add_argument("--min-score", type=int, default=40)
    a = p.parse_args(argv)

    if a.cmd == "monitor":
        return run_monitor(a)
    if a.cmd == "tui":
        if importlib.util.find_spec("textual") is None:
            print("La TUI necesita Textual: apt install python3-textual (o pip install textual).", file=sys.stderr)
            return 2
        from .tui import run_tui
        return run_tui(a)
    if a.cmd == "mcp":
        from ..mcp.server import run_mcp
        return run_mcp(a)
    if a.cmd == "chat":
        from .repl import run_chat
        return run_chat(a)
    if a.cmd == "doctor":
        return doctor(a)
    if a.cmd == "palaces":
        print("\n".join(views.palaces(Store(a.state), colored(), width() if sys.stdout.isatty() else None)))
        return 0
    if a.cmd == "report":
        text = render_markdown(Store(a.state))
        if a.out:
            with open(a.out, "w", encoding="utf8") as f:
                f.write(text)
        else:
            print(text)
        return 0

    try:
        scope = Scope.load(a.scope)
    except FileNotFoundError:
        print(f"No existe {a.scope}. Copia scope.example.toml y declara tus objetivos autorizados.", file=sys.stderr)
        return 2
    agent = build_agent(a, build_executor(a, scope))
    result = run_task(agent, a.task)
    print(clean_block(result.final))
    return 0 if result.completed else 1


if __name__ == "__main__":
    sys.exit(main())
