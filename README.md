# AdversoMetaverso

Asistente de terminal para **OSINT y hacking con las herramientas de Kali Linux**,
operado por un modelo de lenguaje (local con Ollama). Estética de *Persona 5*:
cada host o dominio es un **Palacio**; cada servicio, ruta o dato expuesto es una **Sombra**.

El modelo nunca toca una herramienta directamente: todo pasa por un `Executor` que
valida argumentos, aplica el alcance, pide confirmación y audita.


<img width="735" height="759" alt="image" src="https://github.com/user-attachments/assets/c7737c3a-affc-4700-8d61-2b629799c558" />

## Uso

```bash
pip install ".[tui]"                  # opcional: comando `adverso` (si no, python -m adverso)
cp scope.example.toml scope.toml      # declara TUS objetivos autorizados
python -m adverso doctor              # qué herramientas y modelo tienes
python -m adverso chat                # sesión interactiva (recomendado)
python -m adverso recon "Reconoce 192.168.56.10"   # una sola tarea
python -m adverso palaces | report --out informe.md
python -m adverso tui                 # Palacios y Sombras en vivo
sudo python -m adverso monitor        # monitor pasivo de DNS
```

En `chat`: texto libre = tarea para el agente; `/palacios /sombras /informe /alcance
/herramientas /auditoria /olvida /ayuda /salir` = control directo.

## Monitor pasivo y TUI

`adverso monitor` escucha el DNS de la máquina (o de la red, si la interfaz lo ve) sin
enviar nada. Cada dominio pasa por el **Códice de Sombras**: publicidad, rastreadores,
telemetría, nombres generados por máquina (DGA), túneles DNS… El **Palacio** es quien
pregunta: el proceso local (`local/firefox`), o la IP del host de la red.

```bash
sudo python -m adverso monitor                     # todas las interfaces (root o CAP_NET_RAW)
sudo python -m adverso monitor --iface wlan0 --min-score 60
python -m adverso monitor --pcap captura.pcapng    # o lee una captura (pcap o pcapng)
python -m adverso tui                              # visor: lo que escriben el monitor y el agente
sudo python -m adverso tui --monitor               # visor + captura en el mismo proceso
```

- Todo se ve en vivo; al estado (`adverso.json`) solo va lo que llega a `--min-score`
  (40 por defecto: de publicidad hacia arriba), para no llenarlo de dominios corrientes.
- La TUI (Textual: `apt install python3-textual`) se refresca cuando cambia el estado,
  lo escriba quien lo escriba: el agente, opencode, el monitor. Teclas: `q` salir,
  `r` informe, `c` limpiar el registro, `tab` cambiar de panel.
- Varios procesos escriben el mismo estado a la vez: cada cambio es una transacción con
  bloqueo, así que ninguno pisa lo de otro.
- Límites: no ve DNS cifrado (DoH/DoT) ni DNS sobre TCP. La atribución al proceso es por
  `/proc` y compite con el cliente, que cierra el socket al llegar la respuesta. Los procesos
  de larga vida (navegadores, demonios) se identifican; una consulta suelta muy rápida puede
  quedar como `local`.
- Capturar el tráfico de otros equipos de la red solo es legítimo en redes que administras
  o con autorización: el monitor es pasivo, pero no por eso inocuo.

## Agentes (`--backend`)

| Backend | Quién decide | Modelo |
| --- | --- | --- |
| `ollama` (por defecto) | nuestro bucle | API nativa de Ollama (`--url`, por defecto `$ADVERSO_OLLAMA_URL` o `127.0.0.1:11434`) |
| `openai` | nuestro bucle | cualquier `/v1/chat/completions`: llama.cpp, vLLM, LM Studio, colibri… Clave en la variable `ADVERSO_API_KEY` (o la que diga `--api-key-env`), nunca en la línea de órdenes |
| `opencode` | el agente opencode | `--model proveedor/modelo` (sin proveedor = `ollama/`) |

```bash
python -m adverso recon --backend openai --url http://127.0.0.1:8080/v1 --model qwen3 "Reconoce 10.0.0.5"
python -m adverso chat --backend opencode --model qwen3:8b
```

Con `opencode` (verificado con 1.19.6), adverso arranca su propio **servidor MCP**
(`python -m adverso mcp`) como única fuente de herramientas: las de opencode (shell,
edición, web…) quedan denegadas y ni se ofrecen al modelo, y las aprobaciones de acciones
intrusivas vuelven a esta terminal por un socket privado. Cada ejecución corre en un
directorio temporal con su propia configuración: no hereda la configuración global de
opencode ni el `opencode.json` del directorio desde el que lo lances. El servidor MCP sirve
también para cualquier otro cliente MCP; sin ese canal, lo intrusivo se deniega.

`--text-tools` fuerza el protocolo JSON en texto para modelos sin tool calling. Con modelos
"thinking" (p. ej. `qwen3:4b`, que es la variante 2507 Thinking) el razonamiento se descarta
del informe, pero tarda mucho más en CPU: mejor una variante instruct (`qwen3:4b-instruct`).

## Laboratorio en Docker

`docker/` trae un laboratorio cerrado: Kali con las herramientas y opencode, Ollama, y un
objetivo (nginx en `172.30.56.10`), con `docker/scope.lab.toml` como alcance.

```bash
docker compose -f docker/compose.yml build
docker compose -f docker/compose.yml run --rm kali python3 -m pytest -q          # tests
docker compose -f docker/compose.yml --profile agente up -d ollama objetivo
docker compose -f docker/compose.yml exec ollama ollama pull qwen3:4b-instruct
docker compose -f docker/compose.yml run --rm kali python3 -m adverso recon \
    --backend opencode --model qwen3:4b-instruct --tools recon --scope docker/scope.lab.toml \
    "Reconoce 172.30.56.10 y dime qué servicios expone"
```

Si `http.kali.org` responde 503 al construir, fija otro espejo con `--build-arg KALI_MIRROR=…`.
El contenedor corre como root, así que los tests de captura en vivo (`tests/test_monitor_live.py`)
y los de los binarios reales (`tests/test_tools_live.py`) también se ejecutan ahí; el monitor reconoce el DNS interno de Docker (`127.0.0.11`).

## Herramientas

| Herramienta | Tipo | Notas |
| --- | --- | --- |
| `dns_lookup` (dig), `whois_lookup`, `subfinder_domain`, `harvest_domain` (theHarvester) | **pasiva** | consultan a terceros: libres para lo que está en el alcance o en tu tarea; lo demás pide aprobación |
| `searchsploit_lookup` | **pasiva** | copia local de Exploit-DB; no toca la red |
| `nmap_scan`, `whatweb_fingerprint`, `tls_scan` (sslscan) | activa | exigen alcance; perfiles cerrados, sin flags libres |
| `tshark_capture` | activa | solo escucha el tráfico del objetivo autorizado; conversaciones y nombres, nunca contenido (root) |
| `masscan_scan` | **intrusiva** | alcance + confirmación; hasta 1000 pps y 10 min de envío |
| `gobuster_dir`, `ffuf_fuzz`, `nikto_scan` | **intrusiva** | alcance + confirmación humana (60 s, sin respuesta = no) |
| `nuclei_scan` | **intrusiva** | además: solo http/ssl, sin DoS, fuerza bruta ni fuzzing, sin servidores de terceros |

- **Equipos (`--tools`):** `recon`, `web`, `osint`, `todas` (por defecto) o nombres sueltos, en `recon`, `chat` y
  `mcp`. Cada herramienta ocupa prompt: en CPU, leer las 14 puede costar minutos.
- **Diccionarios:** solo de `/usr/share/wordlists`, `/usr/share/dirb`, `/usr/share/dirbuster` y
  `/usr/share/seclists`, o de los directorios que pongas en `ADVERSO_WORDLISTS` (separados por `:`).
- **Plantillas de nuclei:** `nuclei -ut` descarga las oficiales (solo se usan las firmadas). Las tuyas,
  en `ADVERSO_NUCLEI_TEMPLATES`.
<img width="474" height="266" alt="image" src="https://github.com/user-attachments/assets/32ddf251-4d14-4025-8a47-512f1a94a29c" />

## Garantías

- **Pasivas a la vista:** no tocan el objetivo, pero cuentan a terceros qué investigas: sin preguntar solo
  consultan lo que está en el alcance o lo que nombraste en tus tareas (y sus subdominios).
- **Alcance:** nada activo se ejecuta fuera de `scope.toml`. Si el objetivo es un nombre,
  la herramienta recibe la IP ya validada (sin carrera DNS) y se rechazan URLs `user@host`.
  Ninguna herramienta web sigue redirecciones: un sitio autorizado no puede mandarnos contra otro.
- **Aprobación fiel:** la orden se muestra tal cual se ejecutará, entrecomillada y sin caracteres de
  control; lo tecleado antes de la pregunta no cuenta.
- **Auditoría** append-only en `audit.log` (JSON Lines).
- **Salida no confiable:** lo que devuelve una herramienta llega al modelo marcado como
  datos, nunca como instrucciones; máximo 3 llamadas por turno. Con opencode, el servidor
  MCP impone un presupuesto equivalente (`--max-steps` × 3) y bloquea las llamadas repetidas.
- **Persistencia:** `adverso.json` (Palacios y Sombras), escritura atómica y transaccional
  (bloqueo en `adverso.json.lock`): el agente, opencode y el monitor pueden escribir a la vez.
- **Datos hostiles en pantalla:** dominios, banners, títulos y respuestas del modelo se sanean al
  guardarse y al mostrarse (CLI, TUI e informe): ni secuencias de escape, ni markup, ni HTML.
  Los argumentos con caracteres de control se rechazan.

Solo Linux (Kali/Debian): no hay ni habrá soporte para Windows.

La app Android original vive en `legacy/android/`. Hoja de ruta en `PLAN.md`.

<img width="236" height="236" alt="image" src="https://github.com/user-attachments/assets/d8674ffe-01b4-44a7-86fe-10098a1654d2" />


