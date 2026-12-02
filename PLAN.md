# Plan de trabajo — AdversoMetaverso para Linux (Debian/Kali)

La app Android queda archivada en `legacy/android/`. El proyecto pasa a ser una
herramienta de terminal en **Python** operada por **agentes** (modelo local y
opencode; Claude más adelante) que usan las herramientas de Kali, con la
metáfora de Persona 5: Palacio = host/servicio, Sombra = dominio/hallazgo.

## Decisiones
- Lenguaje: Python ≥ 3.11, TUI con Textual.
- Uso ofensivo: **scope y confirmación**. Lista de objetivos autorizados,
  confirmación humana para acciones intrusivas (hydra, sqlmap, metasploit) y
  registro de auditoría.
- Monitor de red local: incluido como módulo (fase 4).
- Claude: fuera por ahora. La interfaz ya está lista (`LLMClient`/`Runner` en `agents/base.py`): falta el cliente.

## kali-mcp-server: evaluación
Expone 12 herramientas (nmap, nikto, gobuster, dirb, sqlmap, hydra, john, wpscan,
enum4linux, metasploit, server_health, execute_command). No es completo: faltan
masscan, ffuf, nuclei, amass/subfinder, tshark, searchsploit, bettercap…;
devuelve texto crudo; `execute_command` es una puerta abierta; no hay scope,
auditoría ni límites. **Se usará como un backend más tras nuestra capa de
herramientas, no como dependencia directa.**

## Estructura
```
adverso/
  core/     modelos, motor de amenazas, registro, estado (JSON transaccional), saneado de texto
  tools/    una herramienta Kali por módulo: esquema + ejecución + parser JSON
  scope/    objetivos autorizados, política de confirmación, auditoría
  agents/   base (bucle e interfaz), ollama, openai_compat, opencode (claude: fase 6)
  mcp/      servidor MCP propio (stdio) y canal con el proceso padre
  monitor/  monitor pasivo de DNS (conexiones: pendiente)
  ui/       CLI, sesión interactiva, TUI; estilo de terminal y vistas comunes
  reports/  tarjeta de presentación (md/html)
tests/    (CI: .github/workflows/tests.yml, sin root; el resto, en el laboratorio)
docker/   laboratorio: Kali + opencode, Ollama, objetivo (nginx)
legacy/android/   app original (referencia)
```

## Fases
| Fase | Entregable | Hecho cuando |
| --- | --- | --- |
| 0 | Esqueleto, modelo y motor de amenazas portados | Tests portados pasan ✅ |
| 1 | Capa de herramientas (nmap, gobuster, nikto) + guardia de alcance | Escaneo fuera de alcance rechazado; dentro, auditado ✅ |
| 2 | Agente con modelo local | Un modelo pequeño completa un reconocimiento guiado ✅ (qwen3:8b vía Ollama, ~90 s en CPU) |
| 3 | Adaptador opencode + cliente OpenAI-compatible | Misma tarea con otro agente ✅ (opencode 1.19.6 + qwen3:4b-instruct, ~4 min en CPU) |
| 4 | Monitor pasivo y TUI | Palacios y Sombras visibles en vivo ✅ (TUI + captura real en el laboratorio, con nmap escribiendo a la vez) |
| 5 | Más herramientas | masscan, ffuf, nuclei, tshark… cubiertas ✅ (y sslscan, searchsploit, subfinder; 14 en total) |
| 6 | Claude | Al final |

## Notas de la fase 2
- Hardware de desarrollo: 15 GB de RAM, sin GPU. `qwen3:30b` (18 GB) no es viable (agota 280 s sin responder); `qwen3:8b` sí.
- El agente tiene modo nativo (tool calling de Ollama) y modo JSON en texto para modelos sin soporte, como `dolphin-mistral`.
- colibri (motor MoE jerárquico con API OpenAI): candidato para modelos grandes, no probado (ya hay cliente: `--backend openai`).

## Notas de la fase 3
- Tres agentes, mismas garantías: `ollama` y `openai` usan nuestro bucle; `opencode` usa el suyo y recibe las
  herramientas por `adverso mcp`, que envuelve el mismo `Executor`. Las de opencode se deniegan con
  `"permission": {"*": "deny", "adverso_*": "allow"}` (gana la última regla) y no llegan ni a ofrecerse al modelo.
- La confirmación humana no puede ir por el stdin del servidor MCP (es el protocolo): va al proceso padre por un
  socket Unix en un directorio 0700. Los eventos llevan acuse de recibo (sin él, el último se perdía al cerrar).
- opencode 1.19.6, verificado contra el binario (la documentación web describe un esquema "V2" distinto):
  claves `provider`/`mcp`/`agent`/`permission`; `opencode run --format json --pure --title`; la tarea va por stdin
  (como argumento la re-entrecomilla); el `prompt` del agente sustituye al de opencode.
- opencode toma el proyecto de `$PWD`, no del cwd del proceso: lanzado desde un shell usaba el directorio del
  usuario y su `opencode.json`. Se fija `PWD` al directorio temporal (test de regresión incluido).
- Tiempos límite de opencode: 5 s para listar herramientas MCP y 300 s de espera a cabeceras/trozos del proveedor;
  ambos se amplían (en CPU, cargar el modelo y procesar el prompt pasa de 300 s).
- Docker (8 GB): `qwen3:4b` es la variante 2507 Thinking (razona siempre, ~15 min por tarea); `qwen3:4b-instruct`
  hace lo mismo en 3-6 min. `qwen3:8b` no cabe con holgura junto al resto de contenedores.
- Pendiente: probar opencode con un proveedor remoto (sin redefinir `provider`), y con `qwen3:8b` en una máquina con más memoria.

## Notas de la fase 4
- Monitor sin dependencias: socket `AF_PACKET`/`SOCK_DGRAM` (la cabecera de enlace no importa), lector de
  pcap y pcapng, DNS con compresión acotada y nombres saneados. En `lo` cada paquete se ve dos veces: se
  descarta la copia saliente. Duplicados por puente/NAT/retransmisión: misma (id, nombre, tipo) en 2 s.
- El Palacio del monitor es quien pregunta: `local/<proceso>`, `local` o la IP del cliente. Atribución por
  `/proc` (socket UDP → inode → fd); se miran primero los procesos que ya consultaron (17/17 con un proceso
  de larga vida en el laboratorio). Procesos efímeros con respuesta cacheada pueden quedar en `local`.
- Al Store solo va lo que llega a `--min-score` (40); el resto solo se muestra. Volcado cada 2 s por un
  hilo propio: si dependiera del siguiente paquete, en una red tranquila no se vería nada en vivo.
- `Store.transaction()`: `flock` + releer + escribir atómico. Con varios escritores (agente, MCP, monitor)
  el `save()` anterior perdía actualizaciones y resucitaba Palacios borrados.
- Docker: el DNS interno (`127.0.0.11`) se reescribe por DNAT a un puerto aleatorio antes de pasar por `lo`;
  se reconoce por la IP. `adverso monitor` trata SIGTERM como Ctrl+C (vuelca y audita el cierre).
- TUI con Textual 8.2.8 (paquete de Kali). Todo texto ajeno va como `Text`, nunca como markup. Se revisó
  con capturas de pantalla (`export_screenshot` → `rsvg-convert`); ojo: rsvg come los espacios iniciales de
  cada tramo, es un artefacto del renderizado, no de la TUI.
- Pendiente: conexiones (/proc/net/tcp ↔ IPs de las respuestas DNS), filtro BPF en el núcleo para redes con
  mucho tráfico, y lanzar tareas del agente desde la propia TUI (con la confirmación como diálogo).

## Notas de la fase 5
- Siete herramientas nuevas con el mismo contrato: opciones cerradas, sin flags libres, parser a JSON e ingesta a
  Sombras. Los parsers salen de la salida real de cada binario en Kali, no de la documentación.
- Alcance y redirecciones: whatweb seguía redirecciones por defecto, así que un sitio autorizado podía mandarlo contra
  un tercero. `tests/test_tools_live.py` lo comprueba con los cinco binarios web reales (y falla si se quita el arreglo).
- El diccionario era cualquier fichero del disco (se envía línea a línea al objetivo): ahora, lista de directorios con
  rutas reales. La aprobación mostraba la orden en crudo: un argumento con secuencias de escape podía taparla.
- nikto: se clasificaba también el texto de la URL de referencia (`…/vulnerabilities/…`), y una cabecera ausente
  puntuaba 82: un nginx de fábrica salía como EMERGENCIA.
- nuclei: `-ni` (sin interactsh), `-dr` (sin redirecciones), `-pt http,ssl`, etiquetas peligrosas excluidas y `-dut`
  (solo firmadas) salvo que el operador indique su directorio. Sin plantillas descargadas, lo dice y no ejecuta.
- masscan no vale en loopback; nmap sustituye su Sombra cuando identifica el servicio.
- Aspecto: `ui/term.py` (color, reglas, medidores, línea de estado) y `ui/views.py` (vistas comunes a CLI y sesión).
  Sin color si se canaliza o con `NO_COLOR`. Solo símbolos de ancho simple.
- Las 14 herramientas son 2.666 tokens de prompt; el equipo `recon`, 1.374 (150 s de lectura en CPU, 344 s la tarea con
  opencode y qwen3:4b-instruct). Por eso `--tools`. Con la máquina ocupada, las 14 pasaron de 10 min y caducaron.
- Pendiente: hydra, sqlmap y metasploit (decisión del operador: prueban credenciales y explotan), y amass/bettercap.

## Correcciones tras la fase 5
- Pasivas: sin preguntar solo consultan lo que está en el alcance o lo que el operador nombró en sus tareas (y sus
  subdominios); lo demás pide aprobación. searchsploit queda fuera (no sale a la red). En una prueba el modelo se
  inventó un dominio y le lanzó whois y dig sin que nadie lo viera.
- CI en GitHub con Python 3.11 y 3.13 (`pip install ".[dev]"` y tests sin root); comando `adverso` al instalar.
- Monitor: tras arrancar la máquina, el reloj monotónico empieza cerca de 0 y la caché de IP locales no se cargaba
  en los primeros 30 s (las consultas locales salían con la IP en vez del proceso).

## Pendiente
- Fase 6: cliente de Claude (con clave de API; los resultados saldrían a un servicio externo).
- TUI: lanzar tareas del agente desde ella, con la aprobación como diálogo.
- Monitor: conexiones (/proc/net/tcp ↔ IPs de las respuestas DNS) y filtro BPF en el núcleo.
- Herramientas: hydra, sqlmap y metasploit (decisión del operador), amass, bettercap.
- Probar: opencode con un proveedor remoto y con `qwen3:8b`; nuclei con las plantillas oficiales; masscan
  solo tiene prueba manual (en loopback no funciona).

