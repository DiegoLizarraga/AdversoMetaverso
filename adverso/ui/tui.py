"""TUI del Metaverso (Textual): Palacios y Sombras en vivo.

Lee el Store y el registro de auditoría, que escriben otros procesos (el agente,
el servidor MCP de opencode, `adverso monitor`), y se refresca cuando cambian.
Con `--monitor` o `--pcap` además captura DNS en un hilo y lo muestra al vuelo.

Todo texto que viene de fuera (dominios, títulos de hallazgos, banners) se pinta
como `Text`, nunca como markup: un título con "[...]" no puede inyectar estilos.
"""

from __future__ import annotations

import json
import signal
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.widgets import DataTable, Footer, RichLog, Static

from ..core.findings import palace_rank, palace_score
from ..core.models import ThreatTier
from ..core.store import Store
from ..core.text import clean
from ..reports.card import render_markdown
from .term import meter
from .views import kind_name

RED = "#e60012"
TIER_STYLE = {"CALMA": "grey62", "SOSPECHA": "cyan", "ALERTA": "orange1", "CAUTELA": f"bold {RED}", "EMERGENCIA": f"bold {RED}"}
#: Evento de auditoría → (marca, estilo). Mismas marcas que los pasos del agente en la CLI.
AUDIT_SHOWN = {
    "run": ("run ", "bold"), "done": ("ok  ", "green3"), "denied_scope": ("deny", f"bold {RED}"),
    "confirmation": ("ask ", "orange1"), "timeout": ("fail", RED), "failed": ("fail", RED), "invalid_args": ("fail", RED),
    "monitor_start": ("mon ", "cyan"), "monitor_stop": ("mon ", "cyan"), "monitor_error": ("fail", f"bold {RED}"),
}
SPARK = "▁▂▃▄▅▆▇█"


def tier_text(score: int) -> Text:
    t = ThreatTier.of(score)
    return Text(f"{t.label} {score}", style="bold white on " + RED if t.label == "EMERGENCIA" else TIER_STYLE[t.label])


def threat_text(score: int, cells: int = 8) -> Text:
    """Medidor de bloques + puntuación, del color del nivel."""
    style = TIER_STYLE[ThreatTier.of(score).label]
    return Text.assemble((meter(score, cells), style), (f" {score:>3}", style))


def sparkline(values: list[int]) -> str:
    top = max(values, default=0)
    return "".join(SPARK[0] if not v else SPARK[max(1, round(v * (len(SPARK) - 1) / top))] for v in values)


def panel_title(text: str) -> str:
    """Título de marco: Textual lo lee como markup, así que sin corchetes."""
    return clean(text, 60).translate({ord("["): "(", ord("]"): ")"})


class MetaversoApp(App[None]):
    TITLE = "METAVERSO"
    ENABLE_COMMAND_PALETTE = False
    CSS = f"""
    Screen {{ background: #0b0b0b; color: #f2f2f2; }}
    #cabecera {{ height: 1; background: #0b0b0b; padding: 0 1; }}
    #cuerpo {{ height: 1fr; }}
    #izquierda {{ width: 44%; }}
    #derecha {{ width: 1fr; }}
    DataTable, #detalle, #vivo {{
        border: solid #3a3a3a; border-title-color: #f2f2f2; border-title-style: bold;
        border-subtitle-color: #8a8a8a; background: #0b0b0b; scrollbar-size-vertical: 1;
        scrollbar-color: #5a5a5a; scrollbar-background: #0b0b0b;
    }}
    DataTable {{ height: 1fr; overflow-x: hidden; }}
    DataTable:focus, #vivo:focus {{ border: solid {RED}; border-title-color: {RED}; scrollbar-color: {RED}; background-tint: #0b0b0b 0%; }}
    DataTable > .datatable--header {{ background: #0b0b0b; color: #8a8a8a; text-style: none; }}
    DataTable > .datatable--cursor {{ background: #2a0a0d; text-style: bold; }}
    DataTable:focus > .datatable--cursor {{ background: #4a0a10; }}
    #detalle {{ height: 10; padding: 0 1; }}
    #vivo {{ height: 12; }}
    Footer {{ background: #0b0b0b; color: #8a8a8a; }}
    FooterKey .footer-key--key {{ background: #0b0b0b; color: {RED}; text-style: bold; }}
    FooterKey .footer-key--description {{ background: #0b0b0b; color: #8a8a8a; }}
    """
    BINDINGS = [
        Binding("q", "quit", "Salir"),
        Binding("r", "report", "Informe"),
        Binding("c", "clear_log", "Limpiar registro"),
        Binding("tab", "focus_next", "Cambiar panel", show=False),
    ]

    def __init__(self, state: str | Path = "adverso.json", audit: str | Path | None = "audit.log",
                 monitor: Any = None, frames: Any = None, refresh_every: float = 1.0,
                 stop: threading.Event | None = None) -> None:
        super().__init__()
        self.store = Store(state)
        self.audit_path = Path(audit) if audit else None
        self.monitor = monitor  # adverso.monitor.core.Monitor opcional
        self.frames = frames  # iterable de (ts, Datagram): captura en vivo o pcap
        self.refresh_every = refresh_every
        # Al salir se activa: corta la captura en vivo (live.capture lo comprueba).
        self.stop = stop or threading.Event()
        self.selected: str | None = None
        self._mtime = -1.0
        self._audit_pos = 0
        self._monitor_state = "apagado"
        self._activity: deque[int] = deque([0] * 24, maxlen=24)  # consultas DNS por refresco
        self._seen_queries = 0

    # --- composición -----------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Static(id="cabecera")
        with Horizontal(id="cuerpo"):
            with Vertical(id="izquierda"):
                yield DataTable(id="palacios", cursor_type="row", cursor_foreground_priority="renderable")
            with Vertical(id="derecha"):
                yield DataTable(id="sombras", cursor_type="row", cursor_foreground_priority="renderable")
                yield Static(id="detalle", markup=False)
        yield RichLog(id="vivo", max_lines=500, markup=False, wrap=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#palacios", DataTable).add_columns("", "rango", "amenaza", "n", "palacio")
        self.query_one("#sombras", DataTable).add_columns("amenaza", "nombre", "tipo", "origen", "hallazgo")
        for wid, title in (("palacios", "PALACIOS"), ("sombras", "SOMBRAS"), ("detalle", "DETALLE"), ("vivo", "EN VIVO")):
            self.query_one(f"#{wid}").border_title = title
        if self.audit_path and self.audit_path.exists():
            self._audit_pos = self.audit_path.stat().st_size  # solo lo nuevo
        self.refresh_data()
        self.set_interval(self.refresh_every, self.refresh_data)
        if self.monitor is not None and self.frames is not None:
            self._monitor_state = "escuchando"
            self.monitor.on_event = self._from_monitor_thread
            threading.Thread(target=self._run_monitor, name="monitor", daemon=True).start()
        self.query_one("#palacios", DataTable).focus()

    # --- monitor en un hilo -------------------------------------------------------

    def _frames(self) -> Any:
        for item in self.frames:
            if self.stop.is_set():
                return
            yield item

    def _run_monitor(self) -> None:
        try:
            self.monitor.run(self._frames())  # vuelca al Store por su cuenta, también en silencio
            state = "captura terminada"
        except Exception as e:  # CaptureError, PcapError, permisos…
            state = f"error: {e}"
        if not self.stop.is_set():
            try:
                self.call_from_thread(self._set_monitor_state, state)
            except RuntimeError:  # la app se cerró mientras tanto
                pass

    def _from_monitor_thread(self, ev: Any) -> None:
        try:
            self.call_from_thread(self.on_dns_event, ev)
        except RuntimeError:  # la app ya se cerró
            self.stop.set()

    def _set_monitor_state(self, state: str) -> None:
        self._monitor_state = state
        failed = state.startswith("error")
        self.log_line(Text.assemble((time.strftime("%H:%M:%S  "), "grey42"), ("fail " if failed else "mon  ", RED if failed else "cyan"),
                                    (f"monitor: {clean(state)}", "bold" if failed else "")))
        self.refresh_data(force=True)

    def on_dns_event(self, ev: Any) -> None:
        v = ev.verdict
        saved = v.score >= self.monitor.min_score
        self.log_line(Text.assemble(
            (time.strftime("%H:%M:%S  ", time.localtime(ev.ts)), "grey42"), ("dns  ", "cyan" if saved else "grey42"),
            threat_text(v.score, 6), "  ",
            (f"{clean(ev.palace, 20):<20} ", "grey70"), (clean(ev.domain), "bold" if saved else "grey62"),
            (f" {ev.qtype}", "grey42"), (f"  {kind_name(v.kind.name)} · {clean(v.category)}", TIER_STYLE[v.tier.label]),
        ))

    # --- refresco desde disco -----------------------------------------------------

    def refresh_data(self, force: bool = False) -> None:
        try:
            self._tail_audit()
            mtime = self.store.mtime()
            if force or mtime != self._mtime:
                self._mtime = mtime
                self.store.reload()
                self._fill_palaces()
            self._update_header()
        except NoMatches:  # el temporizador saltó mientras la app se cerraba
            pass

    def _update_header(self) -> None:
        palaces = self.store.palaces
        shadows = sum(len(p["findings"]) for p in palaces.values())
        sep = ("  │  ", "grey30")
        line = Text.assemble(("ADVERSO", f"bold {RED}"), (" METAVERSO", "bold"), sep,
                             f"{len(palaces)} palacios  {shadows} sombras")
        if self.monitor is not None:
            st = self.monitor.stats
            self._activity.append(max(0, st.queries - self._seen_queries))
            self._seen_queries = st.queries
            line.append_text(Text.assemble(
                sep, "monitor ", (clean(self._monitor_state, 60), RED if self._monitor_state.startswith("error") else "green3"),
                f"  {st.queries} consultas  {st.new_shadows} nuevas  ", (sparkline(list(self._activity)), RED)))
        line.append_text(Text.assemble(sep, (time.strftime("%H:%M:%S"), "grey62")))
        self.query_one("#cabecera", Static).update(line)

    def _fill_palaces(self) -> None:
        table = self.query_one("#palacios", DataTable)
        ordered = sorted(self.store.palaces.values(), key=palace_score, reverse=True)
        table.clear()
        for p in ordered:
            rank, score = palace_rank(p), palace_score(p)
            name = p["ip"] + (f" ({', '.join(p['names'])})" if p.get("names") else "")
            table.add_row(
                Text(f" {rank.letter} ", style=f"bold white on {RED}" if rank.letter in "SA" else "bold black on grey62"),
                Text(rank.label), threat_text(score), Text(str(len(p["findings"])), justify="right"), Text(clean(name)),
                key=p["ip"],
            )
        table.border_subtitle = str(len(ordered)) if ordered else ""
        keys = [p["ip"] for p in ordered]
        if self.selected not in keys:
            self.selected = keys[0] if keys else None
        if self.selected is not None:
            table.move_cursor(row=keys.index(self.selected), animate=False)
        self._fill_shadows()

    def _fill_shadows(self) -> None:
        table = self.query_one("#sombras", DataTable)
        table.clear()
        p = self.store.palaces.get(self.selected or "")
        if p is None:
            table.border_title, table.border_subtitle = "SOMBRAS", ""
            self.query_one("#detalle", Static).update(Text("Sin Palacios todavía. Lanza un reconocimiento o el monitor.", style="grey50"))
            return
        table.border_title, table.border_subtitle = panel_title(f"SOMBRAS · {p['ip']}"), str(len(p["findings"]))
        for f in sorted(p["findings"].values(), key=lambda f: -f["score"]):
            table.add_row(
                threat_text(f["score"], 6), Text(clean(f["codename"]), style="bold"), Text(kind_name(f["kind"])),
                Text(clean(f["source"]), style="grey62"), Text(clean(f["title"])), key=f["id"],
            )
        self._show_detail(next(iter(sorted(p["findings"].values(), key=lambda f: -f["score"])), None))

    def _show_detail(self, f: dict[str, Any] | None) -> None:
        detail = self.query_one("#detalle", Static)
        detail.border_subtitle = ""
        if f is None:
            detail.update(Text("Palacio sin Sombras.", style="grey50"))
            return
        text = Text.assemble((f"{clean(f['codename'])}  ", "bold"), tier_text(f["score"]),
                             (f"  SOMBRA {kind_name(f['kind'])}\n", "grey70"))
        text.append(clean(f["title"]) + "\n", style="bold")
        ev = f.get("evidence")
        if isinstance(ev, dict):
            for reason in ev.get("motivos", [])[:3]:
                text.append(f"  - {clean(reason)}\n", style="grey70")
            pairs = [(k, v) for k, v in ev.items() if k != "motivos" and v not in (None, [], "")]
            for k, v in pairs[:4]:
                shown = ", ".join(map(str, v)) if isinstance(v, list) else v
                text.append_text(Text.assemble((f"  {clean(k, 14):<14}", "grey42"), (clean(shown, 160) + "\n", "grey70")))
        elif ev is not None:
            text.append("  " + clean(json.dumps(ev, ensure_ascii=False, default=str), 300) + "\n", style="grey62")
        seen = time.strftime("%Y-%m-%d %H:%M", time.localtime(f.get("last_seen", 0)))
        detail.border_subtitle = panel_title(f"{f['source']} · {seen}")
        detail.update(text)

    def _tail_audit(self) -> None:
        if not self.audit_path:
            return
        try:
            size = self.audit_path.stat().st_size
        except FileNotFoundError:
            return
        if size < self._audit_pos:  # rotado o truncado
            self._audit_pos = 0
        if size == self._audit_pos:
            return
        with self.audit_path.open("rb") as fh:
            fh.seek(self._audit_pos)
            chunk = fh.read(size - self._audit_pos)
        complete, _, _ = chunk.rpartition(b"\n")
        self._audit_pos += len(complete) + (1 if complete else 0)
        for raw in complete.splitlines():
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(e, dict) or e.get("event") not in AUDIT_SHOWN:
                continue
            tag, style = AUDIT_SHOWN[e["event"]]
            what = " ".join(clean(x) for x in (e.get("tool"), e.get("target") or e.get("source")) if x)
            extra = e.get("reason") or e.get("error") or ("aprobada" if e.get("approved") else
                                                         "denegada" if "approved" in e else "")
            self.log_line(Text.assemble(
                (time.strftime("%H:%M:%S  ", time.localtime(e.get("ts", time.time()))), "grey42"), (f"{tag} ", style),
                what, (f"  {clean(extra)}" if extra else "", "grey62"),
            ))

    # --- eventos y acciones -------------------------------------------------------

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = event.row_key.value if event.row_key is not None else None
        if event.data_table.id == "palacios":
            if key != self.selected:
                self.selected = key
                self._fill_shadows()
        elif event.data_table.id == "sombras":
            p = self.store.palaces.get(self.selected or "")
            if p is not None and key in p["findings"]:
                self._show_detail(p["findings"][key])

    def log_line(self, text: Text) -> None:
        try:
            self.query_one("#vivo", RichLog).write(text)
        except NoMatches:  # evento del monitor que llega durante el cierre
            pass

    def action_clear_log(self) -> None:
        self.query_one("#vivo", RichLog).clear()

    def action_report(self) -> None:
        path = Path(f"informe-{time.strftime('%Y%m%d-%H%M%S')}.md")
        path.write_text(render_markdown(self.store), encoding="utf8")
        self.notify(f"Informe escrito en {path}", title="Informe")

    def on_unmount(self) -> None:
        self.stop.set()


def run_tui(a: Any) -> int:
    """`adverso tui`: visor en vivo; con --monitor/--pcap, además captura DNS."""
    from ..monitor.core import Monitor, pcap_frames
    from ..monitor.live import CaptureError, capture
    from ..monitor.procs import ProcessResolver
    from ..scope.audit import AuditLog

    stop = threading.Event()
    monitor = frames = None
    source = a.pcap or a.iface or "todas"
    if a.monitor or a.pcap:
        monitor = Monitor(Store(a.state), min_score=a.min_score, resolver=None if a.pcap else ProcessResolver())
        try:
            frames = pcap_frames(a.pcap) if a.pcap else capture(a.iface, stop)
        except CaptureError as e:  # sin root, interfaz inexistente: mejor decirlo antes de abrir la TUI
            print(f"adverso tui: {e}", file=sys.stderr)
            return 2
        AuditLog(a.audit).record("monitor_start", source=source, pcap=bool(a.pcap), min_score=a.min_score, ui="tui")
    app = MetaversoApp(a.state, a.audit, monitor=monitor, frames=frames, stop=stop)
    # kill / cerrar la ventana del terminal: salir como con `q` (y auditar el cierre).
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: app.exit())
    app.run()
    if monitor is not None:
        st = monitor.stats
        AuditLog(a.audit).record("monitor_stop", source=source, queries=st.queries, saved=st.saved,
                                 new_shadows=st.new_shadows, ui="tui")
    return 0
