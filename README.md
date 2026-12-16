# HopRecon

Orquestador ligero en Python para reconocimiento, enumeración y reporte de
máquinas de práctica (HackTheBox, CTFs, laboratorios propios), con búsqueda de
candidatos públicos de exploit y un analista LLM local opcional.

**[Español](#español)** · **[English](#english)**

---

## Español

HopRecon automatiza la parte mecánica de un pentest/CTF: lanza `nmap`, enumera
los servicios encontrados (incluyendo contenido web, directorios y
vhosts/subdominios), busca CVEs/exploits públicos solo después de enumerar y
deja todo documentado en un informe. Opcionalmente usa un modelo local de
[Ollama](https://ollama.com) para sugerir la siguiente fase.

No depende de Docker: ejecuta las herramientas directamente en el entorno
desde el que lances el script. Si estás dentro de un contenedor Kali, usa las
herramientas del contenedor; si estás en tu host, las del host.

> **Aviso legal:** úsalo únicamente contra sistemas para los que tengas
> autorización explícita (tu lab, HackTheBox, ProLabs, un bug bounty con scope
> firmado, etc.). Atacar sistemas sin permiso es ilegal.

### Cómo funciona

Pipeline fijo de `orchestrator.py`:

1. **Reconocimiento** (`phases/recon.py`)
   - `nmap -Pn -T4 --min-rate 1000 -p- <ip>` para descubrir puertos TCP.
   - `nmap -Pn -T4 -sC -sV -p<puertos> <ip>` sobre los puertos abiertos.
2. **Enumeración** (`phases/enum.py`)
   - **HTTP/HTTPS**:
     1. Descarga la home (status, cabeceras, título, tamaño, enlaces y
        hostnames detectados).
     2. `whatweb` y `nikto` si están instalados.
     3. Descubrimiento de directorios/ficheros con la primera herramienta
        disponible: `wfuzz`, `gobuster`, `feroxbuster`, `ffuf`, `dirb` o
        `dirsearch`. Si no hay ninguna, falla o no hay wordlist, usa un sondeo
        HTTP en Python con una lista de rutas comunes.
     4. Descubrimiento de vhosts/subdominios mediante cabecera `Host` contra la
        IP, comparando status, título y tamaño con la respuesta base. Si
        detecta un dominio, también prueba resolución DNS de subdominios.
   - **SMB**: `enum4linux-ng` (o `enum4linux`) y `smbclient -L`.
   - **FTP**: login anónimo con `ftplib` de la librería estándar.
   - **Otros servicios**: captura de banner con socket.
3. **Búsqueda de exploits** (`phases/exploit_assist.py`)
   - `searchsploit` y `msfconsole search` contra banners/versiones.
   - Solo busca en puertos que ya hayan pasado por enumeración.
   - No ejecuta exploits automáticamente.
4. **Analista** (`analyst.py`)
   - Envía el `state.json` a Ollama y pide una fase siguiente en formato fijo.
   - Si Ollama no está disponible o la respuesta no es válida, devuelve
     `manual_review`.
5. **Informe** (`phases/report.py`)
   - Genera `targets/<ip>/report.md` con puertos, hallazgos, candidatos,
     decisiones del analista e histórico de comandos.

Modo `--auto`: tras el recon inicial, encadena lo que recomiende el analista
(recon/enum/exploit_search) hasta `report`/`manual_review` o hasta agotar
`MAX_AUTO_ITERATIONS` (6). Evita repetir acciones ya ejecutadas. Nunca lanza
exploits por su cuenta.

### Qué hace y qué no hace

**Sí hace:**

- Reconocimiento de puertos y versiones con nmap.
- Enumeración determinista por servicio.
- Descubrimiento web de contenido, directorios, vhosts/subdominios y
  tecnologías.
- Búsqueda de candidatos públicos con `searchsploit`/Metasploit.
- Lanzamiento manual de un módulo de Metasploit que tú elijas.
- Analista LLM local opcional.
- Informe en Markdown y estado JSON inspeccionable.

**No hace (a propósito):**

- No genera exploits, payloads ni código de explotación.
- No explota nada automáticamente.
- No descubre objetivos por su cuenta: solo trabaja contra las IPs que le
  pases.
- No sustituye tu criterio: ante ambigüedad, `manual_review`.

### Requisitos

- **Python 3.10+**. Solo librería estándar, sin dependencias externas.
- Herramientas de pentest en el `PATH` del entorno donde ejecutes HopRecon.
  No todas son obligatorias: si falta una, HopRecon lo anota y usa alternativas
  cuando existen.

| Función | Herramientas | Fallback |
|---|---|---|
| Puertos/versiones | `nmap` | — |
| Tecnologías web | `whatweb` | Se omite y se anota |
| Vulnerabilidades web | `nikto` | Se omite y se anota |
| Directorios web | `wfuzz`, `gobuster`, `feroxbuster`, `ffuf`, `dirb`, `dirsearch` | Sondeo HTTP en Python |
| Vhosts/subdominios | Python estándar (`urllib`, `socket`) | — |
| SMB | `enum4linux-ng`/`enum4linux`, `smbclient` | Se omite y se anota |
| FTP | Python estándar (`ftplib`) | — |
| Banners genéricos | Python estándar (`socket`) | — |
| Exploits públicos | `searchsploit`, `msfconsole` | Se omite y se anota |
| Analista | Ollama accesible | `manual_review` |

- Wordlist para directorios. HopRecon busca automáticamente en rutas habituales
  de `dirbuster`, `seclists` y `dirb`. También puedes indicar la tuya con
  `HOPRECON_WORDLIST`.
- Ollama solo si quieres usar el analista.

### Instalación

```bash
git clone https://github.com/HopGD/hoprecon.git
cd hoprecon
```

No hay dependencias Python que instalar.

### Uso rápido

```bash
# Pipeline fijo completo
python3 orchestrator.py 10.10.11.x

# Varias IPs
python3 orchestrator.py 10.10.11.x 10.10.11.y

# Modo automático guiado por el analista
python3 orchestrator.py 10.10.11.x --auto

# Rehacer la enumeración aunque ya estuviera marcada como hecha
python3 orchestrator.py 10.10.11.x --force-enum

# Elegir modelo de Ollama
python3 orchestrator.py 10.10.11.x --model llama3

# Forzar wfuzz y una wordlist concreta
HOPRECON_DIR_TOOL=wfuzz HOPRECON_WORDLIST=/ruta/wordlist.txt \
  python3 orchestrator.py 10.10.11.x --force-enum
```

### Referencia de CLI

#### `orchestrator.py`

```bash
python3 orchestrator.py <ip> [<ip> ...] [opciones]
```

| Parámetro | Descripción |
|---|---|
| `ip ...` | Una o varias IPs objetivo. Obligatorio. |
| `--auto` | Encadena automáticamente las fases que recomiende el analista. |
| `--force-enum` | Repite la enumeración aunque ya estuviera completada en el estado. |
| `--model MODELO` | Modelo de Ollama a usar. Por defecto, el de `lib/ollama_client.py`. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/recon.py`

```bash
python3 phases/recon.py <ip>
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/enum.py`

```bash
python3 phases/enum.py <ip> [--service SERVICIO] [--port PUERTO] [--force]
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `--service SERVICIO` | Enumera solo ese servicio (`http`, `https`, `smb`, `ftp`, etc.). `http` incluye HTTPS. Si se omite, enumera todos. |
| `--port PUERTO` | Enumera solo ese puerto. |
| `--force` | Repite la enumeración aunque ya estuviera marcada como hecha. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/exploit_assist.py`

```bash
python3 phases/exploit_assist.py <ip> [--search] [--run-msf MODULO] [--opts "OPCIONES"]
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `--search` | Busca candidatos públicos con `searchsploit`/`msfconsole search`. Si no se usa `--run-msf`, es el comportamiento por defecto. |
| `--run-msf MODULO` | Lanza el módulo de Metasploit indicado, elegido por ti. |
| `--opts "K=V ..."` | Opciones para el módulo (`RHOSTS=... RPORT=...`). Se separan con `shlex`. |
| `-h`, `--help` | Muestra la ayuda. |

Ejemplo:

```bash
python3 phases/exploit_assist.py 10.10.11.x \
  --run-msf "exploit/windows/smb/ms17_010_eternalblue" \
  --opts "RHOSTS=10.10.11.x RPORT=445"
```

#### `analyst.py`

```bash
python3 analyst.py <ip> [MODELO]
python3 analyst.py <ip> --model MODELO
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `MODELO` / `--model MODELO` | Modelo de Ollama. Opcional. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/report.py`

```bash
python3 phases/report.py <ip>
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `-h`, `--help` | Muestra la ayuda. |

### Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `HOPRECON_WORDLIST` | Autodetección | Ruta a la wordlist de directorios. |
| `HOPRECON_DIR_TOOL` | Primera disponible | Fuerza la herramienta de directorios: `wfuzz`, `gobuster`, `feroxbuster`, `ffuf`, `dirb` o `dirsearch`. |
| `HOPRECON_OLLAMA_URL` | `http://localhost:11434/api/generate` | URL completa de la API de Ollama. Tiene prioridad sobre `OLLAMA_HOST`. |
| `OLLAMA_HOST` | — | Alternativa a `HOPRECON_OLLAMA_URL`; acepta `host:puerto` o una URL. |

Orden de preferencia de herramientas de directorios:
`wfuzz` → `gobuster` → `feroxbuster` → `ffuf` → `dirb` → `dirsearch`.

### Ollama desde dentro de un contenedor

HopRecon no hace `docker exec`. Si lo ejecutas dentro del contenedor y Ollama
está en el host, apunta a una URL accesible desde el contenedor:

```bash
export HOPRECON_OLLAMA_URL=http://<ip-del-host-o-gateway>:11434/api/generate
# o:
export OLLAMA_HOST=http://<ip-del-host>:11434
```

Si el contenedor comparte red con el host, `http://127.0.0.1:11434` puede
valer. Si Ollama solo escucha en `127.0.0.1` del host y el contenedor está en
bridge, arranca Ollama escuchando en `0.0.0.0` o usa la IP/gateway correcta.

Modelo por defecto en `lib/ollama_client.py`:
`richardyoung/qwen4-35b-a3b-rebel-think-uncensored:Q3_K_S`. Puedes cambiarlo
con `--model` o editando `DEFAULT_MODEL`.

### Salidas

```
targets/
└── <ip>/
    ├── state.json   # puertos, hallazgos, candidatos, decisiones e histórico
    ├── raw/         # salida cruda de cada herramienta y sondeos
    └── report.md    # informe final
```

`targets/` está en `.gitignore`.

### Solución de problemas

- **`enum_http` se salta el target**: ya estaba marcado como hecho en
  `state.json`. Usa `--force-enum` o borra `targets/<ip>/state.json`.
- **No encuentra wordlist**: define `HOPRECON_WORDLIST=/ruta/wordlist.txt`.
- **Falta `wfuzz`/`gobuster`/etc.**: se usa el sondeo HTTP en Python; puedes
  instalar la herramienta que prefieras y forzarla con `HOPRECON_DIR_TOOL`.
- **No hay conexión con Ollama**: revisa `HOPRECON_OLLAMA_URL`/`OLLAMA_HOST` y
  que Ollama esté levantado (`ollama serve`).
- **Una herramienta devuelve rc 127 o error**: HopRecon lo registra en
  `raw/` y en los hallazgos; no se interpreta como resultado válido.

---

## English

HopRecon automates the mechanical part of a pentest/CTF: it runs `nmap`,
enumerates discovered services (including web content, directories and
vhosts/subdomains), searches public CVEs/exploits only after enumeration, and
documents everything in a report. It can optionally use a local
[Ollama](https://ollama.com) model to suggest the next phase.

It does not depend on Docker: commands run directly in the environment where
you launch the script. Inside a Kali container it uses the container tools; on
your host it uses the host tools.

> **Legal notice:** use it only against systems you are explicitly authorized
> to test (your lab, HackTheBox, ProLabs, a signed bug bounty scope, etc.).
> Attacking systems without permission is illegal.

### How it works

Fixed `orchestrator.py` pipeline:

1. **Recon** (`phases/recon.py`)
   - `nmap -Pn -T4 --min-rate 1000 -p- <ip>` for TCP port discovery.
   - `nmap -Pn -T4 -sC -sV -p<ports> <ip>` against open ports.
2. **Enumeration** (`phases/enum.py`)
   - **HTTP/HTTPS**:
     1. Fetch the homepage (status, headers, title, size, links and detected
        hostnames).
     2. `whatweb` and `nikto` when installed.
     3. Directory/file discovery with the first available tool: `wfuzz`,
        `gobuster`, `feroxbuster`, `ffuf`, `dirb` or `dirsearch`. If none is
        available, fails or there is no wordlist, it falls back to a pure
        Python HTTP probe using common paths.
     4. Vhost/subdomain discovery through the `Host` header against the IP,
        comparing status, title and size with the baseline response. If a
        domain is detected, it also tries DNS subdomain resolution.
   - **SMB**: `enum4linux-ng` (or `enum4linux`) and `smbclient -L`.
   - **FTP**: anonymous login using stdlib `ftplib`.
   - **Other services**: socket banner grab.
3. **Exploit search** (`phases/exploit_assist.py`)
   - `searchsploit` and `msfconsole search` against banners/versions.
   - Only searches ports that have already gone through enumeration.
   - Never runs exploits automatically.
4. **Analyst** (`analyst.py`)
   - Sends `state.json` to Ollama and asks for the next phase in a fixed format.
   - If Ollama is unavailable or the answer is invalid, returns
     `manual_review`.
5. **Report** (`phases/report.py`)
   - Writes `targets/<ip>/report.md` with ports, findings, candidates, analyst
     decisions and command history.

`--auto` mode: after the initial recon, it chains whatever the analyst
recommends (recon/enum/exploit_search) until `report`/`manual_review` or until
`MAX_AUTO_ITERATIONS` (6) is reached. It avoids repeating actions. It never
launches exploits on its own.

### What it does and does not do

**It does:**

- Port/version recon with nmap.
- Deterministic per-service enumeration.
- Web content, directory, vhost/subdomain and technology discovery.
- Public candidate search with `searchsploit`/Metasploit.
- Manual launch of a Metasploit module you choose.
- Optional local LLM analyst.
- Markdown report and inspectable JSON state.

**It does not (by design):**

- Generate exploits, payloads or exploit code.
- Exploit anything automatically.
- Discover targets on its own: it only works against the IPs you pass.
- Replace your judgement: ambiguous cases return `manual_review`.

### Requirements

- **Python 3.10+**. Standard library only, no external Python dependencies.
- Pentest tools in the `PATH` of the environment where HopRecon runs. They are
  not all mandatory: missing tools are recorded and alternatives are used when
  available.

| Purpose | Tools | Fallback |
|---|---|---|
| Ports/versions | `nmap` | — |
| Web technologies | `whatweb` | Skipped and recorded |
| Web vulnerabilities | `nikto` | Skipped and recorded |
| Web directories | `wfuzz`, `gobuster`, `feroxbuster`, `ffuf`, `dirb`, `dirsearch` | Python HTTP probe |
| Vhosts/subdomains | Python stdlib (`urllib`, `socket`) | — |
| SMB | `enum4linux-ng`/`enum4linux`, `smbclient` | Skipped and recorded |
| FTP | Python stdlib (`ftplib`) | — |
| Generic banners | Python stdlib (`socket`) | — |
| Public exploits | `searchsploit`, `msfconsole` | Skipped and recorded |
| Analyst | Reachable Ollama | `manual_review` |

- A wordlist for directory discovery. HopRecon looks in common `dirbuster`,
  `seclists` and `dirb` paths. You can set your own with
  `HOPRECON_WORDLIST`.
- Ollama only if you want the analyst.

### Installation

```bash
git clone https://github.com/HopGD/hoprecon.git
cd hoprecon
```

There are no Python dependencies to install.

### Quick start

```bash
# Full fixed pipeline
python3 orchestrator.py 10.10.11.x

# Multiple IPs
python3 orchestrator.py 10.10.11.x 10.10.11.y

# Analyst-driven automatic mode
python3 orchestrator.py 10.10.11.x --auto

# Re-run enumeration even if it was already marked as done
python3 orchestrator.py 10.10.11.x --force-enum

# Choose an Ollama model
python3 orchestrator.py 10.10.11.x --model llama3

# Force wfuzz and a specific wordlist
HOPRECON_DIR_TOOL=wfuzz HOPRECON_WORDLIST=/path/wordlist.txt \
  python3 orchestrator.py 10.10.11.x --force-enum
```

### CLI reference

#### `orchestrator.py`

```bash
python3 orchestrator.py <ip> [<ip> ...] [options]
```

| Option | Description |
|---|---|
| `ip ...` | One or more target IPs. Required. |
| `--auto` | Automatically chain the phases recommended by the analyst. |
| `--force-enum` | Re-run enumeration even if already completed in state. |
| `--model MODEL` | Ollama model to use. Defaults to `lib/ollama_client.py`. |
| `-h`, `--help` | Show help. |

#### `phases/recon.py`

```bash
python3 phases/recon.py <ip>
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `-h`, `--help` | Show help. |

#### `phases/enum.py`

```bash
python3 phases/enum.py <ip> [--service SERVICE] [--port PORT] [--force]
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `--service SERVICE` | Enumerate only that service (`http`, `https`, `smb`, `ftp`, etc.). `http` includes HTTPS. If omitted, enumerate all. |
| `--port PORT` | Enumerate only that port. |
| `--force` | Re-run enumeration even if already marked as done. |
| `-h`, `--help` | Show help. |

#### `phases/exploit_assist.py`

```bash
python3 phases/exploit_assist.py <ip> [--search] [--run-msf MODULE] [--opts "OPTIONS"]
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `--search` | Search public candidates with `searchsploit`/`msfconsole search`. This is the default when `--run-msf` is not used. |
| `--run-msf MODULE` | Launch the given Metasploit module, chosen by you. |
| `--opts "K=V ..."` | Module options (`RHOSTS=... RPORT=...`). Parsed with `shlex`. |
| `-h`, `--help` | Show help. |

Example:

```bash
python3 phases/exploit_assist.py 10.10.11.x \
  --run-msf "exploit/windows/smb/ms17_010_eternalblue" \
  --opts "RHOSTS=10.10.11.x RPORT=445"
```

#### `analyst.py`

```bash
python3 analyst.py <ip> [MODEL]
python3 analyst.py <ip> --model MODEL
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `MODEL` / `--model MODEL` | Ollama model. Optional. |
| `-h`, `--help` | Show help. |

#### `phases/report.py`

```bash
python3 phases/report.py <ip>
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `-h`, `--help` | Show help. |

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `HOPRECON_WORDLIST` | Auto-detect | Path to the directory wordlist. |
| `HOPRECON_DIR_TOOL` | First available | Force the directory tool: `wfuzz`, `gobuster`, `feroxbuster`, `ffuf`, `dirb` or `dirsearch`. |
| `HOPRECON_OLLAMA_URL` | `http://localhost:11434/api/generate` | Full Ollama API URL. Takes precedence over `OLLAMA_HOST`. |
| `OLLAMA_HOST` | — | Alternative to `HOPRECON_OLLAMA_URL`; accepts `host:port` or a URL. |

Directory tool preference order:
`wfuzz` → `gobuster` → `feroxbuster` → `ffuf` → `dirb` → `dirsearch`.

### Ollama from inside a container

HopRecon does not run `docker exec`. If you run it inside a container and
Ollama is on the host, point it to a URL reachable from the container:

```bash
export HOPRECON_OLLAMA_URL=http://<host-or-gateway-ip>:11434/api/generate
# or:
export OLLAMA_HOST=http://<host-ip>:11434
```

If the container shares the host network, `http://127.0.0.1:11434` may work.
If Ollama only listens on the host's `127.0.0.1` and the container is on a
bridge network, start Ollama on `0.0.0.0` or use the correct host/gateway IP.

Default model in `lib/ollama_client.py`:
`richardyoung/qwen4-35b-a3b-rebel-think-uncensored:Q3_K_S`. Change it with
`--model` or by editing `DEFAULT_MODEL`.

### Output

```
targets/
└── <ip>/
    ├── state.json   # ports, findings, candidates, decisions and history
    ├── raw/         # raw output from every tool and probe
    └── report.md    # final report
```

`targets/` is listed in `.gitignore`.

### Troubleshooting

- **`enum_http` is skipped**: it was already marked as done in `state.json`.
  Use `--force-enum` or delete `targets/<ip>/state.json`.
- **No wordlist found**: set `HOPRECON_WORDLIST=/path/wordlist.txt`.
- **`wfuzz`/`gobuster`/etc. missing**: the Python HTTP probe is used; install
  your preferred tool and force it with `HOPRECON_DIR_TOOL`.
- **Cannot reach Ollama**: check `HOPRECON_OLLAMA_URL`/`OLLAMA_HOST` and make
  sure Ollama is running (`ollama serve`).
- **A tool returns rc 127 or an error**: HopRecon records it in `raw/` and in
  the findings; it is not treated as valid output.

---

## Estructura / Layout

```
hoprecon/
├── orchestrator.py        # entry point / punto de entrada
├── analyst.py             # Ollama analyst / analista LLM
├── phases/
│   ├── recon.py           # nmap recon
│   ├── enum.py            # service + web enumeration
│   ├── exploit_assist.py  # public exploit search / manual MSF run
│   └── report.py          # Markdown report
├── lib/
│   ├── exec_cmd.py        # command execution in current environment
│   ├── state.py           # per-target JSON state
│   └── ollama_client.py   # minimal Ollama client
└── targets/               # generated per-target data (gitignored)
```
