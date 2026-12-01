"""Los binarios de verdad contra servidores locales (nada sale de la máquina).

Cada prueba se omite si falta su binario; el contenedor de docker/ los tiene todos.
"""

import os
import shutil
import ssl
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from adverso.core.store import Store
from adverso.scope.audit import AuditLog
from adverso.scope.guard import Scope
from adverso.tools.executor import Executor

IN_HOST, OUT_HOST = "127.0.0.1", "127.0.0.2"  # el segundo hace de tercero fuera del alcance


def need(binary):
    return pytest.mark.skipif(shutil.which(binary) is None, reason=f"falta {binary}")


class Web:
    """Servidor local: guarda lo que le piden; `routes` = {ruta: (estado, cabeceras, cuerpo)}."""

    def __init__(self, host, routes=None, default=(404, {}, b"no"), port=0):
        self.hits = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits.append(self.path)
                status, headers, body = (routes or {}).get(self.path.split("?")[0], default)
                self.send_response(status)
                for k, v in {"Content-Type": "text/html", "Content-Length": str(len(body)), **headers}.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_HEAD = do_GET

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer((host, port), H)
        self.url = f"http://{host}:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def words(tmp_path, monkeypatch):
    d = tmp_path / "diccionarios"
    d.mkdir()
    (d / "w.txt").write_text("admin\nnada\nrobots.txt\n")
    monkeypatch.setenv("ADVERSO_WORDLISTS", str(d))
    return str(d / "w.txt")


TEMPLATE = """id: lab-panel
info:
  name: Panel de prueba
  author: adverso
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/", "{{BaseURL}}/admin"]
    redirects: true
    matchers:
      - type: word
        words: ["Panel secreto"]
"""


@pytest.fixture
def templates(tmp_path, monkeypatch):
    d = tmp_path / "plantillas"
    d.mkdir()
    (d / "panel.yaml").write_text(TEMPLATE)
    monkeypatch.setenv("ADVERSO_NUCLEI_TEMPLATES", str(d))


@pytest.fixture
def ex(tmp_path):
    return Executor(Scope.from_entries([IN_HOST], lambda h: []), AuditLog(tmp_path / "a.log"),
                    confirm=lambda *a: True, store=Store(tmp_path / "s.json"))


@pytest.mark.parametrize("tool,binary,extra", [
    pytest.param("whatweb_fingerprint", "whatweb", {}, marks=need("whatweb")),
    pytest.param("gobuster_dir", "gobuster", {"wordlist": True}, marks=need("gobuster")),
    pytest.param("ffuf_fuzz", "ffuf", {"wordlist": True}, marks=need("ffuf")),
    pytest.param("nuclei_scan", "nuclei", {}, marks=need("nuclei")),
    pytest.param("nikto_scan", "nikto", {"max_seconds": 10}, marks=need("nikto")),
])
def test_ninguna_sigue_una_redireccion_fuera_del_alcance(ex, words, templates, tool, binary, extra):
    """Un sitio autorizado que redirige a un tercero no puede hacernos tocarlo."""
    third = Web(OUT_HOST, default=(200, {}, b"<title>tercero</title>Panel secreto"))
    inside = Web(IN_HOST, default=(302, {"Location": third.url + "/fuera"}, b"redirige"))
    try:
        args = {"url": inside.url, **extra}
        if args.get("wordlist"):
            args["wordlist"] = words
        r = ex.run(tool, args)
        assert inside.hits, f"{tool} no llegó a tocar el objetivo: {r}"  # si no, la prueba no probaría nada
        assert third.hits == [], f"{tool} siguió la redirección: {third.hits}"
    finally:
        inside.close()
        third.close()


ROUTES = {"/": (200, {"Server": "lab/1.0"}, b"<title>Lab</title>hola"), "/admin": (200, {}, b"Panel secreto"),
          "/robots.txt": (200, {}, b"User-agent: *")}


@need("ffuf")
def test_ffuf_real(ex, words):
    web = Web(IN_HOST, ROUTES)
    r = ex.run("ffuf_fuzz", {"url": web.url, "wordlist": words})
    web.close()
    assert r["ok"] and {f["path"] for f in r["result"]["found"]} == {"admin", "robots.txt"}
    assert r["new_findings"] == 2


@need("nuclei")
def test_nuclei_real(ex, templates):
    web = Web(IN_HOST, ROUTES)
    r = ex.run("nuclei_scan", {"url": web.url, "min_severity": "info"})
    web.close()
    assert r["ok"], r
    assert [(f["template"], f["severity"]) for f in r["result"]["findings"]] == [("lab-panel", "medium")]


@need("whatweb")
def test_whatweb_real(ex):
    web = Web(IN_HOST, ROUTES)
    r = ex.run("whatweb_fingerprint", {"url": web.url})
    web.close()
    assert r["ok"] and r["result"]["http_status"] == 200, r


@need("sslscan")
@need("openssl")
def test_sslscan_real(ex, tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=lab.local",
                    "-keyout", str(key), "-out", str(crt)], check=True, capture_output=True)
    web = Web(IN_HOST, ROUTES)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    web.srv.socket = ctx.wrap_socket(web.srv.socket, server_side=True)
    r = ex.run("tls_scan", {"target": IN_HOST, "port": web.srv.server_port})
    web.close()
    assert r["ok"], r
    res = r["result"]
    assert "TLSv1.3" in res["protocols"] and res["heartbleed"] is False
    cert = res["certificate"]
    assert cert["subject"] == "lab.local" and cert["self_signed"] and not cert["expired"] and cert["key_bits"] == 2048


@need("searchsploit")
def test_searchsploit_real(ex):
    r = ex.run("searchsploit_lookup", {"query": "vsftpd 2.3.4"})
    assert r["ok"] and r["result"]["total"] >= 1
    assert any("CVE-2011-2523" in e["cve"] for e in r["result"]["exploits"])


@need("tshark")
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="necesita root")
def test_tshark_real(ex):
    web = Web(IN_HOST, ROUTES, port=8099)  # puerto bajo: identifica el lado del servidor
    done = threading.Event()

    def traffic():  # hasta que acabe la captura: tshark arranca despacio en frío
        while not done.wait(0.3):
            urllib.request.urlopen(web.url + "/admin", timeout=5).close()

    t = threading.Thread(target=traffic)
    t.start()
    r = ex.run("tshark_capture", {"target": IN_HOST, "seconds": 8})
    done.set()
    t.join()
    web.close()
    assert r["ok"], r
    assert r["result"]["packets"] > 0
    assert any(c["port"] == 8099 for c in r["result"]["conversations"])
    assert "Panel secreto" not in str(r)  # conversaciones y nombres, nunca contenido
