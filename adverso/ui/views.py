"""Vistas de terminal compartidas por la CLI y la sesión interactiva.

Devuelven líneas listas para imprimir. `on` = con color; `cols` = ancho disponible
(None = no recortar: salida canalizada a un archivo).
"""

from __future__ import annotations

import json
import time
from typing import Any

from ..core.findings import palace_rank, palace_score
from ..core.models import ShadowKind
from ..core.store import Store
from ..core.text import clean
from ..tools.base import Tool
from .term import BOLD, DIM, RED, args_line, paint, rule, threat


def _fit(text: str, cols: int | None, used: int) -> str:
    return clean(text, None if cols is None else max(12, cols - used))


def _plural(n: int) -> str:
    return "sombra" if n == 1 else "sombras"


def _letter(letter: str, on: bool) -> str:
    return paint(f" {letter} ", "1;97;48;5;160" if letter in "SA" else "7", on)


def kind_name(kind: str) -> str:
    """SOMBRA VIGILANTE → VIGILANTE: en una tabla de Sombras sobra la palabra."""
    try:
        return ShadowKind[kind].display.removeprefix("SOMBRA ")
    except KeyError:
        return clean(kind)


def palaces(store: Store, on: bool = False, cols: int | None = None) -> list[str]:
    items = sorted(store.palaces.values(), key=palace_score, reverse=True)
    if not items:
        return ["Sin Palacios todavía."]
    out = [rule("PALACIOS", str(len(items)), on, min(cols or 78, 100))]
    for p in items:
        rank = palace_rank(p)
        name = p["ip"] + (f" ({', '.join(p['names'])})" if p.get("names") else "")
        out.append(f" {_letter(rank.letter, on)} {rank.label:<9} {threat(palace_score(p), on)} "
                   f"{len(p['findings']):>3} {_plural(len(p['findings'])):<7}  {paint(_fit(name, cols, 58), BOLD, on)}")
    return out


def shadows(items: list[dict[str, Any]], on: bool = False, cols: int | None = None, limit: int = 50) -> list[str]:
    """Sombras de los Palacios dados, por gravedad y agrupadas por Palacio."""
    out: list[str] = []
    for p in sorted(items, key=palace_score, reverse=True):
        found = sorted(p["findings"].values(), key=lambda f: -f["score"])
        out.append(rule(clean(p["ip"], 60), f"{len(found)} {_plural(len(found))}", on, min(cols or 78, 100)))
        for f in found[:limit]:
            codename = clean(f["codename"], 12).ljust(12)
            out.append(f"  {threat(f['score'], on, 6)} {paint(codename, BOLD, on)} "
                       f"{kind_name(f['kind']):<11} {_fit(f['title'], cols, 54)}")
        if len(found) > limit:
            out.append(paint(f"  … y {len(found) - limit} más", DIM, on))
    return out


def tool_kind(t: Tool) -> str:
    return "intrusiva" if t.intrusive else ("pasiva" if t.passive else "activa")


def tools(items: list[Tool], on: bool = False, cols: int | None = None) -> list[str]:
    style = {"intrusiva": RED, "activa": "38;5;214", "pasiva": "38;5;78"}
    out: list[str] = []
    for kind in ("pasiva", "activa", "intrusiva"):
        group = [t for t in items if tool_kind(t) == kind]
        if not group:
            continue
        note = {"pasiva": "no tocan el objetivo", "activa": "exigen alcance", "intrusiva": "alcance + confirmación"}[kind]
        out.append(rule({"pasiva": "PASIVAS", "activa": "ACTIVAS", "intrusiva": "INTRUSIVAS"}[kind], note, on, min(cols or 78, 100)))
        out += [f"  {paint(f'{t.name:<22}', style[kind], on)} {_fit(t.description, cols, 26)}" for t in group]
    return out


_AUDIT_STYLE = {"denied_scope": RED, "failed": RED, "timeout": RED, "invalid_args": RED, "monitor_error": RED,
                "confirmation": "38;5;214", "done": "38;5;78"}


def audit(lines: list[str], on: bool = False, cols: int | None = None) -> list[str]:
    out = []
    for raw in lines:
        try:
            e = json.loads(raw)
            ts, event = float(e.pop("ts", 0)), str(e.pop("event"))
        except (ValueError, KeyError, TypeError, AttributeError):
            out.append(clean(raw, cols))
            continue
        rest = " ".join(f"{k}={v}" for k, v in e.items() if k not in ("cmd", "ips") and v not in (None, [], ""))
        out.append(f"  {paint(time.strftime('%d/%m %H:%M:%S', time.localtime(ts)), DIM, on)}  "
                   f"{paint(f'{clean(event, 14):<14}', _AUDIT_STYLE.get(event, ''), on)} {_fit(rest, cols, 34)}")
    return out


def agent_event(kind: str, data: dict[str, Any], on: bool = False, cols: int | None = None) -> str | None:
    """Una línea por paso del agente, como un registro; None si no se muestra."""
    stamp = paint(time.strftime("%H:%M:%S"), DIM, on)
    if kind == "tool_call":
        name = f"{clean(data.get('name'), 22):<22}"
        return f"{stamp}  {paint('run ', BOLD, on)} {name} {_fit(args_line(data.get('args')), cols, 40)}"
    if kind == "tool_result":
        r = data.get("result") or {}
        if r.get("ok"):
            new = r.get("new_findings")
            text = f"+{new} {_plural(new)}" if new else "sin novedades"
            return f"{stamp}  {paint('ok  ', '38;5;78', on)} {clean(data.get('name'), 22):<22} {paint(text, DIM, on)}"
        return f"{stamp}  {paint('fail', RED, on)} {clean(data.get('name'), 22):<22} {_fit(r.get('error', ''), cols, 40)}"
    if kind == "error":
        return f"{stamp}  {paint('fail', RED, on)} {_fit(data.get('error', ''), cols, 18)}"
    return None


def dns_event(ev: Any, on: bool = False, cols: int | None = None) -> str:
    v = ev.verdict
    return (f"{paint(time.strftime('%H:%M:%S', time.localtime(ev.ts)), DIM, on)}  {threat(v.score, on, 6)} "
            f"{clean(ev.palace, 20):<20} {paint(clean(ev.domain), BOLD if v.score >= 40 else '', on)} "
            f"{paint(ev.qtype, DIM, on)}  {kind_name(v.kind.name)} · {clean(v.category)}")
