from __future__ import annotations

import base64
import json

from . import wordlists
from .base import Pin, Tool, ToolError, host_header, require_str, swap_host, url_host, url_parts
from .wordlists import DEFAULT_WORDLIST


class Ffuf(Tool):
    name = "ffuf_fuzz"
    binary = "ffuf"
    description = ("Descubre rutas web por diccionario con autocalibrado: úsala en vez de gobuster_dir cuando el sitio "
                   "responde 200 a todo.")
    intrusive = True
    timeout = 660
    parameters = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "URL base, ej. http://10.0.0.5:8080/app"},
            "wordlist": {"type": "string", "description": f"Ruta del diccionario (por defecto {DEFAULT_WORDLIST})"},
            "extensions": {"type": "string", "description": "Opcional, ej. '.php,.bak'"},
            "rate": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50, "description": "peticiones por segundo"},
        },
        "required": ["url"],
    }

    def target_of(self, args):
        return url_host(require_str(args, "url"))

    def build_command(self, args, pin: Pin | None = None):
        url = require_str(args, "url")
        u = url_parts(url)
        if u.query or u.fragment or "FUZZ" in url:
            raise ToolError("url debe ser solo la base: sin ?consulta, sin #fragmento y sin FUZZ")
        rate = int(args.get("rate", 50))
        if not 1 <= rate <= 200:
            raise ToolError("rate fuera de rango (1-200)")
        # Sin -r: nunca sigue redirecciones (podrían llevar fuera del alcance).
        cmd = ["ffuf", "-w", wordlists.resolve(args), "-s", "-json", "-noninteractive", "-ac",
               "-t", "5", "-rate", str(rate), "-maxtime", "600"]
        ext = args.get("extensions")
        if ext:
            parts = [e.strip() for e in ext.split(",")]
            if not all(e.startswith(".") and e[1:].isalnum() and len(e) <= 8 for e in parts):
                raise ToolError("extensions inválido, ej. '.php,.bak'")
            cmd += ["-e", ",".join(parts)]
        if pin:
            cmd += ["-H", f"Host: {host_header(url)}"]
            url = swap_host(url, pin.ip)
        return [*cmd, "-u", url.rstrip("/") + "/FUZZ"]

    def parse(self, stdout, stderr, args):
        found = []
        for line in stdout.splitlines():
            try:
                r = json.loads(line)
                word = base64.b64decode(r["input"]["FUZZ"]).decode(errors="replace")
            except (ValueError, KeyError, TypeError):
                continue
            if not word.strip() or word.startswith("#"):
                continue  # líneas vacías o comentarios del diccionario: es la propia base
            found.append({"path": word, "status": r.get("status"), "size": r.get("length"),
                          "redirect": r.get("redirectlocation") or None})
        return {"found": found[:500]}
