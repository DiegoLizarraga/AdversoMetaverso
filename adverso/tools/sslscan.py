from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .base import Pin, Tool, ToolError, require_str

_HOST = re.compile(r"^[A-Za-z0-9_.:-]+$")


class SslScan(Tool):
    name = "tls_scan"
    binary = "sslscan"
    description = "Revisa el TLS de un servicio: versiones y cifrados aceptados, Heartbleed y certificado."
    timeout = 180
    parameters = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "IP o host, SIN puerto"},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 443},
        },
        "required": ["target"],
    }

    def target_of(self, args):
        t = require_str(args, "target")
        if "/" in t or not _HOST.match(t) or re.fullmatch(r"[^:]+:\d+", t):
            raise ToolError("target debe ser una IP o un host, sin puerto ni ruta (el puerto va en `port`)")
        return t

    def build_command(self, args, pin: Pin | None = None):
        host, port = self.target_of(args), int(args.get("port", 443))
        if not 1 <= port <= 65535:
            raise ToolError("port fuera de rango")
        cmd = ["sslscan", "--no-colour", "--xml=-", "--connect-timeout=10"]
        if pin:
            cmd.append(f"--sni-name={pin.host}")
            host = pin.ip
        return [*cmd, f"[{host}]:{port}" if ":" in host else f"{host}:{port}"]

    def parse(self, stdout, stderr, args):
        try:
            test = ET.fromstring(stdout).find("ssltest")
        except ET.ParseError as e:
            raise ToolError(f"salida de sslscan ilegible: {e}")
        if test is None:
            raise ToolError("sslscan no pudo conectar por TLS")
        protocols = [f"{p.get('type', '').upper()}v{p.get('version')}" for p in test.findall("protocol") if p.get("enabled") == "1"]
        weak = sorted({c.get("cipher") for c in test.findall("cipher")
                       if c.get("strength") in ("weak", "null", "anonymous") and c.get("cipher")})
        cert = test.find("certificates/certificate")
        pk = cert.find("pk") if cert is not None else None
        return {
            "protocols": protocols,
            "weak_ciphers": weak[:40],
            "heartbleed": any(h.get("vulnerable") == "1" for h in test.findall("heartbleed")),
            "certificate": None if cert is None else {
                "subject": cert.findtext("subject"), "issuer": cert.findtext("issuer"),
                "not_after": cert.findtext("not-valid-after"),
                "expired": cert.findtext("expired") == "true",
                "self_signed": cert.findtext("self-signed") == "true",
                "signature": cert.findtext("signature-algorithm"),
                "key_bits": int(pk.get("bits")) if pk is not None and (pk.get("bits") or "").isdigit() else None,
                "key_type": pk.get("type") if pk is not None else None,
            },
        }
