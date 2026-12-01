from __future__ import annotations

import json
import os

from .base import Pin, Tool, ToolError, host_header, require_str, swap_host, url_host

SEVERITIES = ["info", "low", "medium", "high", "critical"]
TOPICS = {  # temas cerrados → etiquetas de nuclei
    "todo": None,
    "cve": "cve",
    "exposicion": "exposure,config,files,listing",
    "paneles": "panel",
    "tecnologia": "tech",
    "configuracion": "misconfig",
    "tls": "ssl,tls",
}
#: Lo que nunca se lanza: tumba servicios, prueba credenciales o llama a terceros.
EXCLUDED = "dos,fuzz,fuzzing,intrusive,bruteforce,brute-force,default-login,token-spray,oast,osint"


def templates_dir() -> tuple[str, bool]:
    """(directorio de plantillas, ¿es del operador?). El modelo no puede elegirlo."""
    own = os.environ.get("ADVERSO_NUCLEI_TEMPLATES")
    return (own, True) if own else (os.path.expanduser("~/nuclei-templates"), False)


class Nuclei(Tool):
    name = "nuclei_scan"
    binary = "nuclei"
    description = "Comprueba un sitio web con plantillas de vulnerabilidades y malas configuraciones conocidas."
    intrusive = True
    timeout = 1200
    parameters = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "URL base, ej. http://10.0.0.5:8080"},
            "topic": {"type": "string", "enum": sorted(TOPICS), "default": "todo"},
            "min_severity": {"type": "string", "enum": SEVERITIES, "default": "low"},
        },
        "required": ["url"],
    }

    def target_of(self, args):
        return url_host(require_str(args, "url"))

    def build_command(self, args, pin: Pin | None = None):
        url = require_str(args, "url")
        self.target_of(args)
        topic, severity = args.get("topic", "todo"), args.get("min_severity", "low")
        if topic not in TOPICS or severity not in SEVERITIES:
            raise ToolError("topic o min_severity desconocido")
        path, own = templates_dir()
        if not os.path.isdir(path):
            raise ToolError(f"no hay plantillas en {path}: el operador debe descargarlas con `nuclei -ut`")
        cmd = ["nuclei", "-t", path, "-jsonl", "-silent", "-nc", "-no-stdin", "-duc",
               "-ni",  # sin interactsh: nada de llamadas a un servidor de terceros
               "-dr",  # sin redirecciones: podrían llevar fuera del alcance
               "-or", "-pt", "http,ssl", "-rl", "30", "-c", "10", "-etags", EXCLUDED,
               "-s", ",".join(SEVERITIES[SEVERITIES.index(severity):])]
        if not own:
            cmd.append("-dut")  # plantillas oficiales: solo firmadas
        if TOPICS[topic]:
            cmd += ["-tags", TOPICS[topic]]
        if pin:
            cmd += ["-H", f"Host: {host_header(url)}"]
            url = swap_host(url, pin.ip)
        return [*cmd, "-u", url]

    def parse(self, stdout, stderr, args):
        findings = []
        for line in stdout.splitlines():
            try:
                r = json.loads(line)
                info = r["info"]
            except (ValueError, KeyError, TypeError):
                continue
            findings.append({
                "template": r.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "matched_at": r.get("matched-at"),
                "extracted": [str(x)[:200] for x in (r.get("extracted-results") or [])][:5],
                "cve": ((info.get("classification") or {}).get("cve-id") or [])[:5],
            })
        order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
        findings.sort(key=lambda f: order.get(f["severity"], 9))
        return {"findings": findings[:200]}
