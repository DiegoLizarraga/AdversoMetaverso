from __future__ import annotations

import ipaddress
from collections import Counter

from .base import Pin, Tool, ToolError, require_str

FIELDS = ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
          "_ws.col.protocol", "frame.len", "http.host", "tls.handshake.extensions_server_name", "dns.qry.name")
#: Protocolos que llevan credenciales o datos en claro.
CLEARTEXT = {"FTP", "TELNET", "HTTP", "POP", "IMAP", "SMTP", "SNMP", "TFTP", "LDAP", "MySQL", "PGSQL", "RESP", "VNC"}


class Tshark(Tool):
    name = "tshark_capture"
    binary = "tshark"
    description = ("Escucha unos segundos el tráfico de un host o red AUTORIZADOS y resume conversaciones, protocolos y "
                   "nombres (DNS, SNI, Host). No envía nada ni devuelve contenido. Necesita root.")
    timeout = 120
    parameters = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "IP, red CIDR o host cuyo tráfico se escucha"},
            "seconds": {"type": "integer", "minimum": 3, "maximum": 60, "default": 15},
        },
        "required": ["target"],
    }

    def target_of(self, args):
        return require_str(args, "target")

    def build_command(self, args, pin: Pin | None = None):
        target = pin.ip if pin else self.target_of(args)
        seconds = int(args.get("seconds", 15))
        if not 3 <= seconds <= 60:
            raise ToolError("seconds fuera de rango (3-60)")
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            # Un nombre: la guardia lo fija a una IP; aquí solo se valida el resto.
            return ["tshark", "-a", f"duration:{seconds}", "--", target]
        # Filtro de captura en el núcleo: lo que no sea del objetivo ni se llega a leer.
        bpf = f"host {net.network_address}" if net.num_addresses == 1 else f"net {net}"
        cmd = ["tshark", "-i", "any", "-f", bpf, "-a", f"duration:{seconds}", "-c", "20000", "-n", "-Q",
               "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
        for f in FIELDS:
            cmd += ["-e", f]
        return cmd

    def parse(self, stdout, stderr, args):
        conv: Counter = Counter()
        size: Counter = Counter()
        protos: Counter = Counter()
        names: dict[str, set[str]] = {"http": set(), "sni": set(), "dns": set()}
        clear: set[tuple[str, str]] = set()
        packets = 0
        for line in stdout.splitlines():
            c = line.split("\t")
            if len(c) != len(FIELDS):
                continue
            packets += 1
            src, dst = c[0] or c[2], c[1] or c[3]
            sport, dport = c[4] or c[6], c[5] or c[7]
            proto = c[8]
            # Una conversación en los dos sentidos: el puerto bajo identifica el servicio.
            if sport.isdigit() and dport.isdigit() and int(sport) < int(dport):
                key = (dst, src, sport, proto)
            else:
                key = (src, dst, dport, proto)
            conv[key] += 1
            size[key] += int(c[9]) if c[9].isdigit() else 0
            protos[proto] += 1
            if proto in CLEARTEXT:
                clear.add((key[1], proto))
            for kind, value in (("http", c[10]), ("sni", c[11]), ("dns", c[12])):
                if value and len(names[kind]) < 100:
                    names[kind].add(value[:200])
        return {
            "packets": packets,
            "protocols": dict(protos.most_common(20)),
            "conversations": [{"client": k[0], "server": k[1], "port": int(k[2]) if k[2].isdigit() else None, "protocol": k[3],
                               "packets": n, "bytes": size[k]} for k, n in conv.most_common(40)],
            "names": {k: sorted(v) for k, v in names.items()},
            "cleartext": [{"server": s, "protocol": p} for s, p in sorted(clear)],
        }
