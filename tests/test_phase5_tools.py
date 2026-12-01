import json
import sys

import pytest

from adverso.core.findings import ingest
from adverso.core.store import Store
from adverso.core.text import clean, clean_block, has_control
from adverso.reports.card import render_markdown
from adverso.scope.audit import AuditLog
from adverso.scope.guard import Scope
from adverso.tools import wordlists
from adverso.tools.base import Pin, RawResult, ToolError
from adverso.tools.executor import TOOLSETS, Executor, default_tools, select_tools
from adverso.tools.ffuf import Ffuf
from adverso.tools.gobuster import Gobuster
from adverso.tools.masscan import Masscan, count_ports
from adverso.tools.nuclei import EXCLUDED, Nuclei
from adverso.tools.osint import SearchSploit, Subfinder, WhatWeb
from adverso.tools.sslscan import SslScan
from adverso.tools.tshark import FIELDS, Tshark
from adverso.ui.cli import ask_operator

ESC = chr(27)
PIN = Pin("lab.local", "192.168.56.10")


@pytest.fixture
def words(tmp_path, monkeypatch):
    d = tmp_path / "diccionarios"
    d.mkdir()
    (d / "w.txt").write_text("admin\n")
    monkeypatch.setenv("ADVERSO_WORDLISTS", str(d))
    return d / "w.txt"


# --- texto hostil ----------------------------------------------------------------


def test_clean_neutraliza_controles_y_bidi():
    assert clean(f"a{ESC}[2Kb{chr(0x9b)}c{chr(0x202e)}d\n") == r"a\x1b[2Kb\x9bc" + chr(92) + r"u202ed\x0a"
    assert clean_block(f"l1\r\n\tl2{ESC}") == "l1\n\tl2\\x1b"
    assert clean("abcdef", 4) == "abc…" and clean("ñandú ░█") == "ñandú ░█"
    assert has_control("a\x00") and has_control(chr(0x200b)) and not has_control("ruta/ñ?x=1")


def test_argumentos_con_controles_se_rechazan(tmp_path):
    ex = Executor(Scope.from_entries(["10.0.0.0/24"], lambda h: []), AuditLog(tmp_path / "a.log"), confirm=lambda *a: True)
    r = ex.run("gobuster_dir", {"url": f"http://10.0.0.5/{ESC}[1A{ESC}[2K"})
    assert not r["ok"] and "control" in r["error"]


def test_la_aprobacion_muestra_la_orden_sin_escapes(capsys):
    ask_operator(Gobuster(), f"10.0.0.5{ESC}[2K", ["gobuster", "-u", f"http://x/{ESC}[1A", "dos palabras"])
    err = capsys.readouterr().err
    assert ESC not in err and r"\x1b[1A" in err and "'dos palabras'" in err


def test_lo_guardado_y_el_informe_salen_limpios(tmp_path):
    s = Store(tmp_path / "s.json")
    ingest(s, "nikto_scan", "10.0.0.5", None, {"findings": [{"id": "1", "text": f"admin {ESC}]0;x\x07 <script>[a](http://x)"}]})
    [f] = s.palaces["10.0.0.5"]["findings"].values()
    assert ESC not in f["title"] and r"\x1b" in f["title"]
    md = render_markdown(s)
    assert "<script>" not in md.replace("\\<", "") and "\\[a\\](http" in md


def test_nikto_no_puntua_la_url_de_referencia(tmp_path):
    """«See: https://…/vulnerabilities/…» no convierte una cabecera ausente en una emergencia."""
    s = Store(tmp_path / "s.json")
    ingest(s, "nikto_scan", "10.0.0.5", None, {"findings": [
        {"id": "1", "text": "/: The X-Content-Type-Options header is not set. See: https://x/web-vulnerability-scanner/vulnerabilities/y/"},
        {"id": "2", "text": "/x: Vulnerable to CVE-2020-1"}]})
    scores = {f["title"][:5]: f["score"] for f in s.palaces["10.0.0.5"]["findings"].values()}
    assert scores == {"/: Th": 28, "/x: V": 82}


# --- diccionarios ------------------------------------------------------------------


def test_diccionario_solo_de_directorios_permitidos(tmp_path, words, monkeypatch):
    assert wordlists.resolve({"wordlist": str(words)}) == str(words.resolve())
    secret = tmp_path / "id_rsa"
    secret.write_text("secreto")
    link = words.parent / "enlace.txt"
    link.symlink_to(secret)
    for bad in (str(secret), "/etc/passwd", str(words.parent / ".." / "id_rsa"), str(link), str(words.parent) + "X/w.txt"):
        with pytest.raises(ToolError, match="no permitido"):
            wordlists.resolve({"wordlist": bad})
    with pytest.raises(ToolError, match="no encontrado"):
        wordlists.resolve({"wordlist": str(words.parent / "no.txt")})


# --- masscan -----------------------------------------------------------------------


def test_masscan_limites_y_orden():
    assert count_ports("22,80,8000-8100") == 103
    for bad in ("0", "70000", "90-80", "1-2-3", "80;id", ""):
        with pytest.raises(ToolError):
            count_ports(bad)
    m = Masscan()
    assert m.build_command({"target": "lab.local", "ports": "80"}, PIN)[-1] == "192.168.56.10"
    assert m.build_command({"target": "10.0.0.0/24", "ports": "1-200"})[-1] == "10.0.0.0/24"
    with pytest.raises(ToolError, match="demasiado grande"):
        m.build_command({"target": "10.0.0.0/8", "ports": "80"})
    with pytest.raises(ToolError):
        m.validate({"target": "10.0.0.1", "ports": "80", "rate": 100000})


def test_masscan_parse_tolerante_y_no_duplica_lo_de_nmap(tmp_path):
    out = ('[\n{   "ip": "10.0.0.5",   "timestamp": "1", "ports": [ {"port": 80, "proto": "tcp", "status": "open"} ] },\n'
           '{   "ip": "10.0.0.5",   "timestamp": "1", "ports": [ {"port": 22, "proto": "tcp", "status": "open"} ] }\n,\nbasura\n]')
    r = Masscan().parse(out, "", {})
    assert r["hosts"] == [{"address": "10.0.0.5", "up": True, "open_ports": [
        {"port": 22, "protocol": "tcp"}, {"port": 80, "protocol": "tcp"}]}]
    assert Masscan().parse("", "", {}) == {"hosts": []}
    s = Store(tmp_path / "s.json")
    assert ingest(s, "masscan_scan", "10.0.0.5", None, r) == 2
    nmap = {"hosts": [{"address": "10.0.0.5", "up": True, "open_ports": [{"port": 80, "protocol": "tcp", "service": "http"}]}]}
    ingest(s, "nmap_scan", "10.0.0.5", None, nmap)  # sustituye a la de masscan en el 80
    ingest(s, "masscan_scan", "10.0.0.5", None, r)  # y masscan ya no la repite
    found = s.palaces["10.0.0.5"]["findings"].values()
    assert sorted((f["source"], f["title"].split()[0]) for f in found) == [("masscan", "22/tcp"), ("nmap", "80/tcp")]


# --- ffuf --------------------------------------------------------------------------


def test_ffuf_orden_fijada_y_parse(words):
    args = {"url": "https://lab.local:8443/app/", "wordlist": str(words), "extensions": ".php,.bak"}
    cmd = Ffuf().build_command(args, PIN)
    assert cmd[-1] == "https://192.168.56.10:8443/app/FUZZ" and "Host: lab.local:8443" in cmd and "-r" not in cmd
    assert cmd[cmd.index("-e") + 1] == ".php,.bak"
    for bad in ({"url": "http://x/?a=1"}, {"url": "http://x/FUZZ"}, {"url": "http://x", "extensions": "php -x"}):
        with pytest.raises(ToolError):
            Ffuf().build_command({"wordlist": str(words), **bad})
    out = json.dumps({"input": {"FUZZ": "YWRtaW4="}, "status": 301, "length": 5, "redirectlocation": "http://otro/"}) + "\nno json\n{}\n"
    assert Ffuf().parse(out, "", {}) == {"found": [{"path": "admin", "status": 301, "size": 5, "redirect": "http://otro/"}]}


# --- nuclei ------------------------------------------------------------------------


def test_nuclei_orden_segura(tmp_path, monkeypatch):
    monkeypatch.setenv("ADVERSO_NUCLEI_TEMPLATES", str(tmp_path))
    cmd = Nuclei().build_command({"url": "http://lab.local", "topic": "cve", "min_severity": "high"}, PIN)
    for flag in ("-ni", "-dr", "-duc", "-no-stdin"):
        assert flag in cmd
    assert cmd[cmd.index("-etags") + 1] == EXCLUDED and "dos" in EXCLUDED.split(",") and "bruteforce" in EXCLUDED.split(",")
    assert cmd[cmd.index("-s") + 1] == "high,critical" and cmd[cmd.index("-pt") + 1] == "http,ssl"
    assert cmd[-1] == "http://192.168.56.10" and "Host: lab.local" in cmd and "-dut" not in cmd
    monkeypatch.delenv("ADVERSO_NUCLEI_TEMPLATES")
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(ToolError, match="nuclei -ut"):
        Nuclei().build_command({"url": "http://lab.local"})
    (tmp_path / "nuclei-templates").mkdir()
    assert "-dut" in Nuclei().build_command({"url": "http://lab.local"})  # oficiales: solo firmadas


def test_nuclei_parse_e_ingesta(tmp_path):
    out = "\n".join(json.dumps(x) for x in [
        {"template-id": "a", "info": {"name": "Info", "severity": "info"}, "matched-at": "http://x/"},
        {"template-id": "b", "info": {"name": "RCE", "severity": "critical", "classification": {"cve-id": ["CVE-2024-1"]}},
         "matched-at": "http://x/b", "extracted-results": ["v1"]}]) + "\nruido"
    r = Nuclei().parse(out, "", {})
    assert [f["severity"] for f in r["findings"]] == ["critical", "info"]
    s = Store(tmp_path / "s.json")
    assert ingest(s, "nuclei_scan", "lab.local", "10.0.0.5", r) == 2
    top = max(s.palaces["10.0.0.5"]["findings"].values(), key=lambda f: f["score"])
    assert top["title"] == "RCE (CVE-2024-1)" and top["kind"] == "DEVOURER"


# --- sslscan -----------------------------------------------------------------------

SSL = """<document><ssltest host="h" sniname="h" port="443">
<protocol type="ssl" version="3" enabled="1"/><protocol type="tls" version="1.0" enabled="1"/><protocol type="tls" version="1.3" enabled="1"/>
<heartbleed sslversion="TLSv1.2" vulnerable="1"/>
<cipher status="accepted" cipher="ADH-AES128-SHA" strength="anonymous"/><cipher status="accepted" cipher="OK" strength="strong"/>
<certificates><certificate type="short"><signature-algorithm>sha1</signature-algorithm><pk error="false" type="RSA" bits="1024"/>
<subject>lab.local</subject><issuer>lab.local</issuer><self-signed>true</self-signed>
<not-valid-after>Jan 1 2020</not-valid-after><expired>true</expired></certificate></certificates></ssltest></document>"""


def test_sslscan_orden_parse_e_ingesta(tmp_path):
    assert SslScan().build_command({"target": "lab.local", "port": 8443}, PIN)[-2:] == ["--sni-name=lab.local", "192.168.56.10:8443"]
    assert SslScan().build_command({"target": "fe80::1"})[-1] == "[fe80::1]:443"
    for bad in ("lab.local:443", "https://lab.local/", "10.0.0.0/24"):
        with pytest.raises(ToolError):
            SslScan().target_of({"target": bad})
    r = SslScan().parse(SSL, "", {})
    assert r["protocols"] == ["SSLv3", "TLSv1.0", "TLSv1.3"] and r["weak_ciphers"] == ["ADH-AES128-SHA"] and r["heartbleed"]
    assert r["certificate"]["expired"] and r["certificate"]["key_bits"] == 1024
    s = Store(tmp_path / "s.json")
    ingest(s, "tls_scan", "10.0.0.5", None, r)
    titles = " | ".join(f["title"] for f in s.palaces["10.0.0.5"]["findings"].values())
    for part in ("Heartbleed", "SSLv3", "TLSv1.0", "cifrados", "caducado", "autofirmado", "1024 bits"):
        assert part in titles
    with pytest.raises(ToolError, match="no pudo conectar"):
        SslScan().parse("<document/>", "", {})


# --- tshark ------------------------------------------------------------------------


def test_tshark_solo_el_objetivo_y_sin_contenido(tmp_path):
    cmd = Tshark().build_command({"target": "10.0.0.5", "seconds": 5})
    assert cmd[cmd.index("-f") + 1] == "host 10.0.0.5" and "-n" in cmd
    assert Tshark().build_command({"target": "lab.local"}, PIN)[4] == "host 192.168.56.10"
    assert "net 10.0.0.0/24" in Tshark().build_command({"target": "10.0.0.0/24"})
    assert not any(f.startswith(("data", "http.file", "http.auth", "ftp.request.arg")) for f in FIELDS)

    def row(src, dst, sport, dport, proto, size, host="", sni="", dns=""):
        return "\t".join([src, dst, "", "", sport, dport, "", "", proto, str(size), host, sni, dns])

    out = "\n".join([row("10.0.0.7", "10.0.0.5", "40000", "21", "FTP", 80), row("10.0.0.5", "10.0.0.7", "21", "40000", "FTP", 90),
                     row("10.0.0.5", "1.1.1.1", "50000", "443", "TLSv1.3", 200, sni="example.com"), "línea rota"])
    r = Tshark().parse(out, "", {})
    assert r["packets"] == 3 and r["conversations"][0] == {"client": "10.0.0.7", "server": "10.0.0.5", "port": 21,
                                                           "protocol": "FTP", "packets": 2, "bytes": 170}
    assert r["cleartext"] == [{"server": "10.0.0.5", "protocol": "FTP"}] and r["names"]["sni"] == ["example.com"]
    s = Store(tmp_path / "s.json")
    assert ingest(s, "tshark_capture", "10.0.0.5", None, r) == 1


# --- OSINT -------------------------------------------------------------------------


def test_searchsploit_y_subfinder():
    s = SearchSploit()
    assert s.build_command({"query": "vsftpd 2.3.4"}) == ["searchsploit", "--json", "--disable-colour", "vsftpd", "2.3.4"]
    for bad in ("-u", "nginx -x 1", "a;id", "$(id)", "x"):
        with pytest.raises(ToolError):
            s.target_of({"query": bad})
    r = s.parse(json.dumps({"RESULTS_EXPLOIT": [{"EDB-ID": "1", "Title": "T", "Codes": "CVE-2011-2523;OSVDB-1", "Verified": "1"}]}), "", {})
    assert r["total"] == 1 and r["exploits"][0]["cve"] == ["CVE-2011-2523"] and r["exploits"][0]["verified"]
    out = '{"host":"api.example.com","input":"example.com"}\n{"host":"-mal"}\nruido\n'
    assert Subfinder().parse(out, "", {})["hosts"] == [{"name": "api.example.com", "ip": None}]


def test_whatweb_no_sigue_redirecciones():
    assert "--follow-redirect=never" in WhatWeb().build_command({"url": "http://10.0.0.5"})


# --- conjunto ----------------------------------------------------------------------


def test_todas_las_activas_respetan_el_alcance(tmp_path, words, monkeypatch):
    """Ninguna herramienta que toque un objetivo se ejecuta fuera del alcance, aunque se apruebe."""
    monkeypatch.setenv("ADVERSO_NUCLEI_TEMPLATES", str(tmp_path))
    ex = Executor(Scope.from_entries(["10.0.0.0/24"], lambda h: ["8.8.8.8"]), AuditLog(tmp_path / "a.log"), confirm=lambda *a: True)
    for t in ex.tools.values():
        t.execute = lambda cmd: pytest.fail(f"se ejecutó {cmd}")  # type: ignore[method-assign]
    base = {"target": "8.8.8.8", "url": "http://8.8.8.8/", "ports": "80", "wordlist": str(words)}
    for name, t in ex.tools.items():
        if t.passive:
            continue
        props = t.parameters["properties"]
        for host in ("8.8.8.8", "fuera.example"):
            args = {k: v.replace("8.8.8.8", host) for k, v in base.items() if k in props}
            r = ex.run(name, args)
            assert not r["ok"] and "fuera de alcance" in r["error"], (name, args, r)


def test_clasificacion_de_las_herramientas():
    kinds = {n: ("pasiva" if t.passive else "intrusiva" if t.intrusive else "activa") for n, t in default_tools().items()}
    assert {n for n, k in kinds.items() if k == "intrusiva"} == {"masscan_scan", "gobuster_dir", "ffuf_fuzz", "nikto_scan", "nuclei_scan"}
    assert {n for n, k in kinds.items() if k == "activa"} == {"nmap_scan", "whatweb_fingerprint", "tls_scan", "tshark_capture"}
    for t in default_tools().values():
        assert t.parameters["type"] == "object" and t.description and t.binary


def test_equipos_de_herramientas():
    assert set(select_tools()) == set(select_tools("osint,todas")) == set(default_tools())
    assert set(select_tools("recon")) == set(TOOLSETS["recon"])
    assert set(select_tools("osint, nmap_scan")) == {*TOOLSETS["osint"], "nmap_scan"}
    for names in TOOLSETS.values():
        assert set(names) <= set(default_tools())
    for bad in ("inventado", "", ","):
        with pytest.raises(ValueError):
            select_tools(bad)


def test_vistas_sin_color_ni_escapes(tmp_path):
    from adverso.ui import views

    s = Store(tmp_path / "s.json")
    assert views.palaces(s) == ["Sin Palacios todavía."]
    with s.transaction():
        s.palaces["10.0.0.5"] = {"ip": "10.0.0.5", "names": [f"x{ESC}[2J"], "findings": {"f": {
            "id": "f", "source": "nikto", "title": f"T{ESC}[2J", "kind": "CORRUPT", "score": 82, "codename": "NIEBLA"}}}
    text = "\n".join(views.palaces(s) + views.shadows(list(s.palaces.values())) + views.tools(list(default_tools().values()))
                     + views.audit([json.dumps({"ts": 0, "event": "run", "target": f"a{ESC}b"}), "no json"])
                     + [views.agent_event("tool_call", {"name": f"n{ESC}", "args": {"a": f"{ESC}[2K"}}) or ""])
    assert ESC not in text and "████████░░  82 CAUTELA" in text and "INTRUSIVAS" in text
    assert ESC in "\n".join(views.palaces(s, on=True))  # con color sí hay secuencias: las nuestras


def test_linea_de_estado_solo_en_terminal(capsys):
    from adverso.ui.term import Status

    st = Status(sys.stderr)
    st.start("modelo")  # no es una terminal: no dibuja nada
    st.say("línea")
    st.stop()
    assert capsys.readouterr().err in ("", "línea\n") and RawResult(0, "", "").returncode == 0
