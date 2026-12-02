"""Las pasivas no tocan el objetivo, pero cuentan a terceros qué se investiga.

Sin preguntar solo consultan lo que está en el alcance o lo que el operador nombró
en su tarea (y sus subdominios); lo demás necesita aprobación.
"""

import json
import subprocess
import sys
from pathlib import Path

from adverso.agents.base import Agent
from adverso.agents.opencode import OpencodeAgent
from adverso.scope.audit import AuditLog
from adverso.scope.guard import Scope
from adverso.tools.base import RawResult
from adverso.tools.executor import Executor, names_in
from adverso.tools.osint import Dig, SearchSploit, Whois
from adverso.ui.cli import ask_operator

ROOT = Path(__file__).resolve().parent.parent


class Recorder:
    def __init__(self, answer=False):
        self.asked, self.answer = [], answer

    def __call__(self, tool, target, cmd):
        self.asked.append((tool.name, target))
        return self.answer


def make(tmp_path, answer=False):
    ran = []

    class FakeDig(Dig):
        def execute(self, cmd):
            ran.append(cmd[-2])
            return RawResult(0, "", "")

    class FakeWhois(Whois):
        def execute(self, cmd):
            ran.append(cmd[-1])
            return RawResult(0, "", "")

    class FakeSploit(SearchSploit):
        def execute(self, cmd):
            ran.append("searchsploit")
            return RawResult(0, '{"RESULTS_EXPLOIT": []}', "")

    confirm = Recorder(answer)
    scope = Scope.from_entries(["10.0.0.0/24", "lab.local", "*.corp.test"], lambda h: [])
    ex = Executor(scope, AuditLog(tmp_path / "a.log"), confirm=confirm,
                  tools={"dns_lookup": FakeDig(), "whois_lookup": FakeWhois(), "searchsploit_lookup": FakeSploit()})
    return ex, confirm, ran


def test_nombres_de_la_tarea():
    text = "OSINT de Example.COM. y api.lab.local, correo root@corp.test, ip 10.0.0.5 y 172.16.0.0/16; informe.md"
    assert names_in(text) >= {"example.com", "api.lab.local", "corp.test", "10.0.0.5", "172.16.0.0/16"}
    assert names_in("reconoce el servidor") == set() and names_in("") == set()


def test_sin_tarea_ni_alcance_pregunta_y_se_respeta_el_no(tmp_path):
    ex, confirm, ran = make(tmp_path)
    r = ex.run("dns_lookup", {"domain": "inventado-por-el-modelo.com"})
    assert not r["ok"] and "no está en el alcance ni en la tarea" in r["error"] and ran == []
    assert confirm.asked == [("dns_lookup", "inventado-por-el-modelo.com")]
    last = json.loads((tmp_path / "a.log").read_text().splitlines()[-1])
    assert last["event"] == "confirmation" and last["approved"] is False and "pasiva" in last["reason"]


def test_lo_nombrado_en_la_tarea_y_el_alcance_no_preguntan(tmp_path):
    ex, confirm, ran = make(tmp_path)
    ex.begin_task("OSINT de example.com y de la red 172.16.0.0/16")
    for tool, args in [("dns_lookup", {"domain": "example.com"}), ("dns_lookup", {"domain": "api.example.com"}),
                       ("whois_lookup", {"target": "172.16.4.4"}), ("whois_lookup", {"target": "10.0.0.7"}),
                       ("dns_lookup", {"domain": "lab.local"}), ("dns_lookup", {"domain": "vpn.corp.test"}),
                       ("searchsploit_lookup", {"query": "vsftpd 2.3.4"})]:
        assert ex.run(tool, args)["ok"], (tool, args)
    assert confirm.asked == [] and len(ran) == 7
    for tool, args in [("dns_lookup", {"domain": "example.com.evil.net"}), ("dns_lookup", {"domain": "notexample.com"}),
                       ("whois_lookup", {"target": "10.0.1.1"}), ("dns_lookup", {"domain": "corp.test.evil"})]:
        assert not ex.run(tool, args)["ok"], (tool, args)
    assert len(confirm.asked) == 4


def test_aprobada_se_ejecuta(tmp_path):
    ex, confirm, ran = make(tmp_path, answer=True)
    assert ex.run("whois_lookup", {"target": "otro.org"})["ok"] and ran == ["otro.org"]


def test_el_agente_registra_la_tarea(tmp_path):
    ex, confirm, ran = make(tmp_path)

    class Client:
        native_tools = True

        def __init__(self):
            self.script = [{"content": "", "tool_calls": [{"function": {"name": "dns_lookup", "arguments": {"domain": "www.ejemplo.mx"}}}]},
                           {"content": "", "tool_calls": [{"function": {"name": "dns_lookup", "arguments": {"domain": "invento.io"}}}]},
                           {"content": "listo"}]

        def chat(self, messages, tools):
            return self.script.pop(0)

    r = Agent(Client(), ex).run("Haz OSINT de ejemplo.mx")
    assert r.completed and ran == ["www.ejemplo.mx"] and confirm.asked == [("dns_lookup", "invento.io")]


def test_opencode_pasa_la_tarea_al_servidor_mcp(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text('[scope]\ntargets = ["10.0.0.0/24"]\n')
    agent = OpencodeAgent(model="ollama/x", ollama_url="http://x", scope_path=str(scope), audit_path=str(tmp_path / "a.log"),
                          state_path=str(tmp_path / "s.json"), confirm=lambda *a: False, opencode_bin="/no/existe")
    agent.run("OSINT de ejemplo.mx")
    agent.run("y ahora de otro.org")  # se acumulan en la sesión
    cmd = agent.mcp_command("/tmp/b.sock")
    assert cmd[cmd.index("--task-names") + 1] == "ejemplo.mx,otro.org"


def test_servidor_mcp_real_aplica_el_limite(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text('[scope]\ntargets = ["10.0.0.0/24"]\n')
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "dns_lookup", "arguments": {"domain": "inventado.com"}}}
    stdin = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n" + json.dumps(call) + "\n"
    p = subprocess.run([sys.executable, "-m", "adverso", "mcp", "--scope", str(scope), "--audit", str(tmp_path / "a.log"),
                        "--state", str(tmp_path / "s.json"), "--task-names", "ejemplo.mx"],
                       input=stdin, capture_output=True, text=True, cwd=ROOT, timeout=30)
    reply = json.loads(p.stdout.splitlines()[1])["result"]
    assert reply["isError"] and "no está en el alcance ni en la tarea" in reply["content"][0]["text"]


def test_la_pregunta_dice_por_que(capsys):
    ask_operator(Dig(), "inventado.com", ["dig", "inventado.com"])
    assert "CONSULTA FUERA DEL ALCANCE Y DE LA TAREA" in capsys.readouterr().err
