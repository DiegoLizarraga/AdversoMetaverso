"""De la salida cruda de las herramientas a Palacios y Sombras.

Un **Palacio** es un host (clave: su IP). Una **Sombra** es un hallazgo en él:
un servicio expuesto, una ruta web sensible, un aviso de nikto. Cada Sombra tiene
tipo, puntuación y nombre en clave estable; el Palacio hereda un rango.
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from .models import PalaceRank, ShadowKind as K, ThreatTier, Verdict
from .store import Store
from .text import clean
from .threat import codename_for

# servicio -> (tipo, puntuación, motivo). Lo que no figura cae en ANONYMOUS.
_SERVICES: dict[str, tuple[K, int, str]] = {
    "telnet": (K.GREEDY, 70, "Telnet: credenciales y sesión en claro"),
    "ftp": (K.GREEDY, 58, "FTP: credenciales en claro"),
    "tftp": (K.GREEDY, 60, "TFTP: sin autenticación"),
    "microsoft-ds": (K.WATCHER, 66, "SMB expuesto"),
    "netbios-ssn": (K.WATCHER, 60, "NetBIOS expuesto"),
    "msrpc": (K.WATCHER, 55, "RPC expuesto"),
    "ms-wbt-server": (K.WATCHER, 68, "RDP expuesto"),
    "vnc": (K.WATCHER, 68, "VNC expuesto"),
    "mysql": (K.DEVOURER, 80, "Base de datos MySQL accesible por red"),
    "postgresql": (K.DEVOURER, 78, "Base de datos PostgreSQL accesible por red"),
    "ms-sql-s": (K.DEVOURER, 80, "SQL Server accesible por red"),
    "mongodb": (K.DEVOURER, 88, "MongoDB accesible por red"),
    "redis": (K.DEVOURER, 88, "Redis accesible por red"),
    "memcached": (K.DEVOURER, 82, "Memcached accesible por red"),
    "snmp": (K.WATCHER, 60, "SNMP expuesto"),
    "ssh": (K.WANDERER, 12, "SSH: superficie esperada"),
    "http": (K.WANDERER, 15, "Servicio web"),
    "https": (K.WANDERER, 12, "Servicio web cifrado"),
    "domain": (K.WANDERER, 15, "DNS"),
}

_PATHS = [  # (fragmento, tipo, puntuación, motivo)
    (".git", K.DEVOURER, 90, "Repositorio .git expuesto"),
    (".env", K.DEVOURER, 90, "Archivo .env expuesto"),
    (".htpasswd", K.DEVOURER, 85, "Credenciales .htpasswd"),
    ("backup", K.DEVOURER, 75, "Posible copia de seguridad"),
    (".bak", K.DEVOURER, 70, "Archivo de respaldo"),
    ("phpmyadmin", K.CORRUPT, 78, "Panel phpMyAdmin"),
    ("admin", K.WATCHER, 64, "Panel de administración"),
    ("login", K.WATCHER, 50, "Formulario de acceso"),
    ("config", K.WATCHER, 62, "Archivo/ruta de configuración"),
    ("robots.txt", K.WANDERER, 10, "robots.txt"),
    ("index.", K.WANDERER, 8, "Página de inicio"),
]

_URL = re.compile(r"https?://\S+")
_NIKTO = [
    ("server: ", K.WANDERER, 14),
    ("vulnerab", K.CORRUPT, 82), ("cve-", K.CORRUPT, 85), ("outdated", K.CORRUPT, 70),
    ("remote code", K.CORRUPT, 92), ("directory indexing", K.WATCHER, 66),
    ("admin", K.WATCHER, 64), ("password", K.WATCHER, 66), ("header", K.ANONYMOUS, 28),
]


_NUCLEI = {
    "critical": (K.DEVOURER, 96), "high": (K.CORRUPT, 86), "medium": (K.CORRUPT, 70),
    "low": (K.WATCHER, 48), "info": (K.WANDERER, 14),
}


def _fid(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:12]


def _palace(store: Store, ip: str, name: str | None) -> dict[str, Any]:
    now = time.time()
    ip, name = clean(ip, 255), clean(name, 255) if name else None
    p = store.palaces.setdefault(ip, {"ip": ip, "names": [], "first_seen": now, "findings": {}})
    p["last_seen"] = now
    if name and name not in p["names"]:
        p["names"].append(name)
    return p


def _shadow(p: dict[str, Any], source: str, key: str, title: str, kind: K, score: int, evidence: Any = None) -> bool:
    fid = _fid(p["ip"], source, key)
    new = fid not in p["findings"]
    p["findings"][fid] = {
        "id": fid, "source": source, "title": clean(title, 300), "kind": kind.name, "score": score,
        "codename": codename_for(f"{p['ip']}/{key}"), "evidence": evidence,
        "first_seen": p["findings"].get(fid, {}).get("first_seen", time.time()), "last_seen": time.time(),
    }
    return new


def ingest(store: Store, tool: str, target: str, pinned_ip: str | None, result: dict[str, Any]) -> int:
    """Vuelca el resultado de una herramienta en el Store. Devuelve las Sombras nuevas."""
    with store.transaction():  # otros procesos pueden estar escribiendo a la vez
        return _ingest(store, tool, target, pinned_ip, result)


def _ingest(store: Store, tool: str, target: str, pinned_ip: str | None, result: dict[str, Any]) -> int:
    added = 0
    if tool in ("nmap_scan", "masscan_scan"):
        source = tool.partition("_")[0]
        for h in result.get("hosts", []):
            if not h.get("up") or not h.get("address"):
                continue
            p = _palace(store, h["address"], h.get("hostname") or (target if target != h["address"] else None))
            for port in h.get("open_ports", []):
                key = f"{port['protocol']}/{port['port']}"
                if source == "masscan" and _fid(p["ip"], "nmap", key) in p["findings"]:
                    continue  # nmap ya sabe qué servicio es: no duplicar la Sombra
                if source == "nmap":
                    p["findings"].pop(_fid(p["ip"], "masscan", key), None)
                svc = port.get("service") or "desconocido"
                kind, score, why = _SERVICES.get(svc, (K.ANONYMOUS, 30, f"Servicio {svc} sin antecedentes"))
                product = " ".join(x for x in (port.get("product"), port.get("version")) if x)
                title = f"{port['port']}/{port['protocol']} {svc}" + (f" ({product})" if product else "")
                added += _shadow(p, source, key, f"{title}: {why}", kind, score, port)
    elif tool in ("gobuster_dir", "ffuf_fuzz", "nikto_scan", "nuclei_scan"):
        ip = pinned_ip or target
        p = _palace(store, ip, target if target != ip else None)
        if tool in ("gobuster_dir", "ffuf_fuzz"):
            for f in result.get("found", []):
                path = (f.get("path") or "").lower()
                kind, score, why = next(((k, s, w) for frag, k, s, w in _PATHS if frag in path), (K.ANONYMOUS, 25, "Ruta descubierta"))
                added += _shadow(p, tool.partition("_")[0], path, f"/{path.lstrip('/')} [{f.get('status')}]: {why}", kind, score, f)
        elif tool == "nuclei_scan":
            for f in result.get("findings", []):
                kind, score = _NUCLEI.get(f.get("severity") or "", (K.ANONYMOUS, 26))
                cve = f" ({', '.join(f['cve'])})" if f.get("cve") else ""
                added += _shadow(p, "nuclei", f"{f.get('template')}|{f.get('matched_at')}", f"{f.get('name')}{cve}", kind, score, f)
        else:
            for f in result.get("findings", []):
                text = f.get("text", "")
                low = _URL.sub("", text).lower()  # «…/vulnerabilities/…» en la referencia no es un hallazgo
                kind, score = next(((k, s) for frag, k, s in _NIKTO if frag in low), (K.ANONYMOUS, 30))
                added += _shadow(p, "nikto", f.get("id") or text[:60], text[:200], kind, score, None)
    elif tool == "dns_lookup":
        p = _osint_palace(store, target)
        for r in result.get("records", []):
            added += _shadow(p, "dns", f"{r['type']}/{r['data']}", f"{r['type']} {r['data']}", K.WANDERER, 8, r)
    elif tool in ("harvest_domain", "subfinder_domain"):
        p = _osint_palace(store, target)
        for h in result.get("hosts", []):
            if h["name"] != target:
                label = f"{h['name']}" + (f" → {h['ip']}" if h.get("ip") else "")
                added += _shadow(p, tool.partition("_")[0], h["name"], f"Subdominio {label}", K.ANONYMOUS, 22, h)
        for e in result.get("emails", []):
            added += _shadow(p, "harvest", e, f"Correo expuesto {e}", K.SEDUCER, 42, None)
    elif tool == "whatweb_fingerprint":
        p = _palace(store, pinned_ip or target, target if target != (pinned_ip or target) else None)
        for tech, vals in result.get("technologies", {}).items():
            if tech in ("HTTPServer", "X-Powered-By", "PHP", "WordPress", "Apache", "nginx", "Joomla", "Drupal") or vals:
                v = " ".join(map(str, vals))
                added += _shadow(p, "whatweb", tech, f"Tecnología {tech} {v}".strip(), K.ANONYMOUS, 28 if v else 18, vals)
    elif tool == "tls_scan":
        p = _palace(store, pinned_ip or target, target if target != (pinned_ip or target) else None)
        for key, title, kind, score in _tls_shadows(result):
            added += _shadow(p, "sslscan", key, title, kind, score, result.get("certificate") if key.startswith("cert") else None)
    elif tool == "tshark_capture":
        for c in result.get("cleartext", []):
            p = _palace(store, c["server"], None)
            added += _shadow(p, "tshark", c["protocol"], f"{c['protocol']}: tráfico en claro observado", K.WATCHER, 60, c)
    return added


def _tls_shadows(r: dict[str, Any]) -> list[tuple[str, str, K, int]]:
    out: list[tuple[str, str, K, int]] = []
    if r.get("heartbleed"):
        out.append(("heartbleed", "Heartbleed (CVE-2014-0160): memoria del servidor legible", K.DEVOURER, 96))
    for proto in r.get("protocols", []):
        if proto in ("SSLv2", "SSLv3"):
            out.append((proto, f"{proto} activo: protocolo roto", K.CORRUPT, 82))
        elif proto in ("TLSv1.0", "TLSv1.1"):
            out.append((proto, f"{proto} activo: protocolo obsoleto", K.WATCHER, 52))
    weak = r.get("weak_ciphers") or []
    if weak:
        out.append(("cifrados", f"{len(weak)} cifrados débiles o anónimos (p. ej. {weak[0]})", K.CORRUPT, 70))
    cert = r.get("certificate") or {}
    if cert.get("expired"):
        out.append(("cert-caducado", f"Certificado caducado ({cert.get('not_after')})", K.WATCHER, 60))
    if cert.get("self_signed"):
        out.append(("cert-autofirmado", "Certificado autofirmado", K.ANONYMOUS, 34))
    if cert.get("key_type") == "RSA" and (cert.get("key_bits") or 4096) < 2048:
        out.append(("cert-clave", f"Clave RSA de {cert['key_bits']} bits", K.CORRUPT, 72))
    return out


def ingest_dns(store: Store, palace: str, domain: str, verdict: Verdict, count: int, qtypes: list[str],
               ips: list[str], process: str | None, ts: float) -> bool:
    """Consultas observadas por el monitor. Llamar dentro de `store.transaction()`.

    Una Sombra por (Palacio, dominio); las repeticiones suman consultas. Devuelve
    True si la Sombra es nueva.
    """
    p = _palace(store, palace, None)
    fid = _fid(palace, "monitor", domain)
    f = p["findings"].get(fid)
    if f is None:
        f = p["findings"][fid] = {
            "id": fid, "source": "monitor", "codename": verdict.codename, "first_seen": ts,
            "evidence": {"consultas": 0, "tipos": [], "ips": [], "motivos": [], "proceso": process},
        }
    ev = f["evidence"]
    ev["consultas"] = ev.get("consultas", 0) + count
    ev["tipos"] = sorted(set(ev.get("tipos", [])) | set(qtypes))
    ev["ips"] = sorted(set(ev.get("ips", [])) | set(ips))[:16]
    ev["motivos"] = verdict.reasons
    ev["proceso"] = process or ev.get("proceso")
    f.update(title=f"{domain}: {verdict.category}", kind=verdict.kind.name, score=verdict.score,
             last_seen=max(ts, f.get("last_seen", 0)))
    return ev["consultas"] == count


def _osint_palace(store: Store, domain: str) -> dict[str, Any]:
    """Un dominio investigado de forma pasiva es un Palacio más (clave: el dominio)."""
    return _palace(store, domain, None)


def palace_score(p: dict[str, Any]) -> int:
    scores = sorted((f["score"] for f in p["findings"].values()), reverse=True)
    if not scores:
        return 0
    return min(100, scores[0] + 2 * min(len(scores) - 1, 8))  # la peor Sombra manda; el resto suma poco


def palace_rank(p: dict[str, Any]) -> PalaceRank:
    return PalaceRank.of(palace_score(p))


def palace_tier(p: dict[str, Any]) -> ThreatTier:
    return ThreatTier.of(palace_score(p))
