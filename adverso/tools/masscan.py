from __future__ import annotations

import ipaddress
import json
import re

from .base import Pin, Tool, ToolError, require_str
from .nmap import _PORTS

WAIT = 3  # s que espera respuestas tardías
BUDGET = 600  # s de envío como máximo
_RECORD = re.compile(r'\{\s*"ip".*\}')


def count_ports(spec: str) -> int:
    if not _PORTS.match(spec):
        raise ToolError("ports inválido, ej. '80,443,8000-8100'")
    total = 0
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        if "-" in hi or not 1 <= int(lo) <= int(hi or lo) <= 65535:
            raise ToolError(f"rango de puertos inválido: {part}")
        a, b = int(lo), int(hi or lo)
        total += b - a + 1
    return total


class Masscan(Tool):
    name = "masscan_scan"
    binary = "masscan"
    description = "Barrido rápido de puertos TCP en una IP o red grande (sin detectar servicios: para eso, nmap_scan)."
    intrusive = True  # ruidoso y capaz de saturar enlaces pequeños
    timeout = BUDGET + 120
    parameters = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "IP, red CIDR o host"},
            "ports": {"type": "string", "description": "ej. '22,80,443,8000-8100'"},
            "rate": {"type": "integer", "minimum": 10, "maximum": 1000, "default": 100, "description": "paquetes por segundo"},
        },
        "required": ["target", "ports"],
    }

    def target_of(self, args):
        return require_str(args, "target")

    def build_command(self, args, pin: Pin | None = None):
        target = pin.ip if pin else self.target_of(args)
        ports, rate = require_str(args, "ports"), int(args.get("rate", 100))
        if not 10 <= rate <= 1000:
            raise ToolError("rate fuera de rango (10-1000)")
        n_ports = count_ports(ports)
        try:
            hosts = ipaddress.ip_network(target, strict=False).num_addresses
        except ValueError:
            hosts = 1  # un nombre: la guardia lo fija a una IP antes de ejecutar
        if hosts * n_ports / rate > BUDGET:
            raise ToolError(f"demasiado grande: {hosts} hosts x {n_ports} puertos a {rate} pps no cabe en {BUDGET} s; "
                            "reduce la red o los puertos, o sube rate")
        return ["masscan", "-p", ports, "--rate", str(rate), "--wait", str(WAIT), "-oJ", "-", target]

    def parse(self, stdout, stderr, args):
        hosts: dict[str, list[dict]] = {}
        # El JSON de masscan es irregular (comas sueltas según la versión): registro a registro.
        for line in stdout.splitlines():
            m = _RECORD.search(line)
            try:
                rec = json.loads(m.group(0)) if m else None
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            for p in rec.get("ports") or []:
                if p.get("status") == "open":
                    hosts.setdefault(str(rec["ip"]), []).append({"port": int(p["port"]), "protocol": p.get("proto", "tcp")})
        return {"hosts": [{"address": ip, "up": True, "open_ports": sorted(ports, key=lambda p: p["port"])}
                          for ip, ports in sorted(hosts.items())]}
