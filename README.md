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
   - **Sistema operativo:** se parsea de la propia salida de `-sV`/`-sC`
     (`Service Info`, `smb-os-discovery`, `ldap-rootdse`, banners) y se muestra
     en el escaneo y en el informe, **sin lanzar un `nmap -O` extra** que
     ralentice el escaneo. Si quieres forzarlo, exporta `HOPRECON_OS_DETECT=1`.
2. **Enumeración** (`phases/enum.py`)
   - **HTTP/HTTPS**:
     1. Descarga la home (status, cabeceras, título, tamaño, enlaces y
        hostnames detectados). Detecta si la IP redirige a un dominio/vhost
        (`Location`) y, si es así, vuelve a pedir la home con
        `Host: <dominio>` para enumerar el sitio real.
     2. `whatweb` y `nikto` si están instalados (`nikto` con `-vhost` cuando
        hay dominio).
     3. Calibra falsos 404/wildcards con rutas aleatorias y filtra esa firma
        para no llenar el informe de ruido.
     4. Descubrimiento de directorios/ficheros con la primera herramienta
        disponible: `gobuster`, `feroxbuster`, `ffuf`, `wfuzz`, `dirb` o
        `dirsearch`. Si no hay ninguna, falla o no hay wordlist, usa un sondeo
        HTTP en Python con una lista de rutas comunes. Se prueban tanto el
        sitio principal como los vhosts encontrados, enviando el `Host`
        correcto pero conectando siempre a la IP.
     5. Pasada de extensiones sobre el sitio principal (`index` -> `index.php`,
        `backup` -> `backup.zip`, etc.) y fuzzing recursivo de los directorios
        interesantes encontrados (`/panel`, `/uploads`, APIs, etc.) con una
        wordlist reducida ampliada con extensiones. Así no se queda solo en
        nombres sin extensión ni en la raíz. Se controla con `HOPRECON_EXT*` y
        `HOPRECON_RECURSE*`.
     6. Descubrimiento de vhosts/subdominios mediante cabecera `Host` contra la
        IP, usando una wordlist de DNS de SecLists si existe y comparando
        contra la respuesta base **y contra vhosts aleatorios** (para no marcar
        el vhost por defecto como hallazgo). Después prueba resolución DNS de
        subdominios para los dominios detectados o `--domain`.
   - **SMB**: `enum4linux-ng` (o `enum4linux`) y `smbclient -L`.
   - **Active Directory** (`enum_ad`): se activa automáticamente si hay
     indicadores AD (LDAP 389/636/3268/3269, Kerberos 88/464 o dominio SMB /
     Windows). Sin credenciales intenta:
     - LDAP RootDSE anónimo (`ldapsearch`, o `nmap --script ldap-rootdse` como
       fallback) para obtener dominio, base DN, DC/hostname y confirmar AD.
     - Consultas LDAP anónimas de usuarios, grupos y equipos si el servidor lo
       permite.
     - SMB/RPC anónimo: `rpcclient` (`srvinfo`, `querydominfo`,
       `enumdomusers`, `enumdomgroups`), `lookupsid.py` de impacket si hace
       falta, y parseo de `enum4linux`/`smbclient` ya ejecutados (incluye
       recursos compartidos).
     - **AS-REP Roasting** sin credenciales con `GetNPUsers.py` (impacket) si
       Kerberos está abierto y hay dominio/lista de usuarios. Si ya conoces
       usuarios, pásalos con `--users-file usuarios.txt` (o
       `HOPRECON_AD_USERS_FILE`): se prueban primero (se normalizan
       `DOMINIO\usuario`, `usuario@dominio`, `usuario:pass` y comentarios `#`)
       y se aplica a todos los objetivos del orquestador.
     - Revisa también la firma SMB (`smb2-security-mode`) y avisa si es débil.
     También puedes forzarlo con `--service ad`.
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
   - Incluye un **análisis web determinista** (directorios a recursar, ficheros
     con 200, rutas 401/403, comandos de fuzzing sugeridos y estado de los
     vhosts) que se genera aunque el LLM responda corto o no esté disponible.

Modo `--auto`: tras el recon inicial, encadena lo que recomiende el analista
(recon/enum/exploit_search) hasta `report`/`manual_review` o hasta agotar
`MAX_AUTO_ITERATIONS` (6). Evita repetir acciones ya ejecutadas. Nunca lanza
exploits por su cuenta.

### Qué hace y qué no hace

**Sí hace:**

- Reconocimiento de puertos y versiones con nmap, incluyendo sistema
  operativo a partir de `-sV`/`-sC` (sin escaneo extra).
- Enumeración determinista por servicio.
- Enumeración de Active Directory sin credenciales (LDAP anónimo, SMB/RPC,
  usuarios/grupos/equipos, recursos SMB, AS-REP roasting y firma SMB).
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
| SMB | `enum4linux-ng`/`enum4linux`, `smbclient`, `rpcclient` | Se omite y se anota |
| Active Directory | `ldapsearch`, `rpcclient`, `smbclient`, `impacket` (`GetNPUsers.py`, `lookupsid.py`), scripts NSE de nmap | Se omite lo que falte y se anota |
| Sistema operativo | `nmap -sV/-sC` (opcional `nmap -O` con `HOPRECON_OS_DETECT=1`) | Se infiere de banners si es posible |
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

No hay dependencias Python que instalar. Para usarlo como comando desde
cualquier directorio, enlaza el lanzador `hoprecon` en tu `PATH`:

```bash
sudo ln -sf "$(pwd)/hoprecon" /usr/local/bin/hoprecon
# o, si prefieres /bin:
sudo ln -sf "$(pwd)/hoprecon" /bin/hoprecon
```

El lanzador resuelve su propia ruta real, así que puedes moverlo o
symlinkearlo sin romper los imports de `lib/` y `phases/`.

### Usar HopRecon dentro del contenedor `hop_lab` (Docker)

El proyecto del lab (`Lab/dockerfile`) ya monta dos volúmenes:

- `HOP_HOME` → `/home/kali`: tu carpeta de trabajo; ahí se crean los `targets/`.
- `HOP_TOOLS` → `/tools`: carpeta para herramientas propias.

Al arrancar el contenedor y cada vez que `Hop_Lab_Manager.py` abre una shell se
ejecuta `hop-tools-init`, que enlaza en `/usr/local/bin` cada herramienta que
encuentre en `/tools`. No hay que reconstruir la imagen ni tocar el contenedor:
basta con dejar el repo de HopRecon dentro de la carpeta `HOP_TOOLS` del host
(definida en `Lab/dockerfile/.env`):

```bash
# En el host, dentro de HOP_TOOLS (por ejemplo ~/Descargas/tools)
git clone https://github.com/HopGD/hoprecon.git
# o copia tu copia local:
cp -a /ruta/a/hoprecon ~/Descargas/tools/hoprecon
```

El repo tiene que estar completo dentro de `/tools/hoprecon` (con
`orchestrator.py`, `lib/`, `phases/` y el lanzador `hoprecon`). Un symlink del
host a una ruta que no esté montada dentro del contenedor no se resolverá
dentro; si quieres enlazar en vez de copiar, monta también esa ruta o apunta
`HOP_TOOLS` a la carpeta que contiene el repo.

Dentro del contenedor:

```bash
cd /home/kali
hoprecon 10.129.143.231
```

Los resultados se crean en `./targets/10.129.143.231/` del directorio desde el
que lances el comando, es decir `/home/kali/targets/...` dentro del contenedor,
que en el host aparece dentro de `HOP_HOME`.

Si añades el repo con el contenedor ya arrancado, abre una shell nueva desde el
menú (o ejecuta `hop-tools-init` dentro del contenedor) y `hoprecon` aparecerá
en el `PATH`. Si no usas el lab de Docker sino un contenedor propio, monta el
repo en `/tools/hoprecon` y enlaza `hoprecon/hoprecon` en `/usr/local/bin` (o
añade `/tools/hoprecon` al `PATH`).

**Ollama con el lab:** el contenedor usa `network_mode: host`, así que
`localhost:11434` dentro del contenedor es tu host y Ollama funciona sin tocar
nada. Si usas otro contenedor sin red host, exporta
`HOPRECON_OLLAMA_URL=http://host.docker.internal:11434/api/generate` (o la IP
del gateway) o lanza HopRecon con `--no-llm`.

### Uso rápido

```bash
# Pipeline fijo completo
hoprecon 10.10.11.x
# equivalente: python3 orchestrator.py 10.10.11.x

# Varias IPs / hosts
hoprecon 10.10.11.x 10.10.11.y

# Lista desde fichero (un objetivo por línea, # para comentarios)
hoprecon -f targets.txt

# Lista separada por comas
hoprecon 10.10.11.1,10.10.11.2

# Modo automático guiado por el analista
hoprecon 10.10.11.x --auto

# Sin Ollama (no espera al analista)
hoprecon 10.10.11.x --no-llm

# Rehacer la enumeración aunque ya estuviera marcada como hecha
hoprecon 10.10.11.x --force-enum

# Dominio base para vhosts/subdominios (típico en HTB)
hoprecon 10.10.11.x --domain target.htb

# Elegir modelo de Ollama
hoprecon 10.10.11.x --model llama3

# Forzar una herramienta y una wordlist concreta
HOPRECON_DIR_TOOL=gobuster HOPRECON_WORDLIST=/ruta/wordlist.txt \
  hoprecon 10.10.11.x --force-enum

# Lista de usuarios conocidos para AD/AS-REP (se aplica a todos los objetivos)
hoprecon 10.10.11.x --users-file usuarios.txt

# Forzar solo la enumeración AD con tu lista de usuarios
python3 phases/enum.py 10.10.11.x --service ad --users-file usuarios.txt --force

# Enmascarar el tráfico con proxychains (requiere configurarlo antes)
hoprecon 10.10.11.x --mask
# alias: --enmask, --anonymize
```

**Dónde se guardan los resultados:** en `./targets/<objetivo>/` del
directorio desde el que lanzas `hoprecon`, no en la carpeta del repositorio.
Así puedes lanzarlo desde `/home/kali/HTB/50/34` y tener ahí su `targets/`,
y desde otro directorio tener otro `targets/` distinto. Se puede cambiar la
raíz con `HOPRECON_TARGETS_DIR=/ruta/a/mis/targets`.

### Referencia de CLI

#### `orchestrator.py`

```bash
hoprecon <ip|host> [<ip|host> ...] [opciones]
# o: python3 orchestrator.py <ip|host> [<ip|host> ...] [opciones]
```

| Parámetro | Descripción |
|---|---|
| `targets ...` | Una o varias IPs/hosts, una lista separada por comas o la ruta a un fichero. |
| `-f`, `--targets-file` | Fichero con un objetivo por línea (se ignoran comentarios con `#`). Se puede repetir. |
| `--auto` | Encadena automáticamente las fases que recomiende el analista. |
| `--force-enum` | Repite la enumeración aunque ya estuviera completada en el estado. |
| `--model MODELO` | Modelo de Ollama a usar. Por defecto, el de `lib/ollama_client.py` o `HOPRECON_OLLAMA_MODEL`. |
| `--no-llm` | No llama a Ollama; hace recon/enum/exploit_search/report y para. |
| `--domain DOMINIO` | Dominio base para probar vhosts/subdominios (ej. `target.htb`). Equivale a `HOPRECON_DOMAIN`. |
| `--users-file FICHERO` / `--userlist FICHERO` | Fichero con usuarios conocidos (uno por línea) para AD/AS-REP. Se aplica a todos los objetivos. Equivale a `HOPRECON_AD_USERS_FILE`. |
| `--mask` / `--enmask` / `--anonymize` | Relanza HopRecon bajo proxychains para enmascarar tu IP. Requiere proxychains instalado y una cadena configurada. Fuerza `nmap -sT`. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/recon.py`

```bash
python3 phases/recon.py <ip>
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `--mask` / `--enmask` / `--anonymize` | Relanza bajo proxychains para enmascarar la IP. |
| `-h`, `--help` | Muestra la ayuda. |

#### `phases/enum.py`

```bash
python3 phases/enum.py <ip> [--service SERVICIO] [--port PUERTO] [--force] [--domain DOMINIO] [--users-file FICHERO] [--mask]
```

| Parámetro | Descripción |
|---|---|
| `ip` | IP objetivo. Obligatorio. |
| `--service SERVICIO` | Enumera solo ese servicio (`http`, `https`, `smb`, `ftp`, `ad`, etc.). `http` incluye HTTPS; `ldap`/`kerberos` equivalen a `ad`. Si se omite, enumera todos y activa AD si hay indicadores. |
| `--port PUERTO` | Enumera solo ese puerto. |
| `--force` | Repite la enumeración aunque ya estuviera marcada como hecha. |
| `--domain DOMINIO` | Dominio base para vhosts/subdominios. |
| `--users-file FICHERO` / `--userlist FICHERO` | Fichero con usuarios conocidos (uno por línea) para AD/AS-REP. Equivale a `HOPRECON_AD_USERS_FILE`. |
| `--mask` / `--enmask` / `--anonymize` | Relanza bajo proxychains para enmascarar la IP. |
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
| `HOPRECON_TARGETS_DIR` | `./targets` (CWD) | Raíz donde se crean las carpetas de cada objetivo. |
| `HOPRECON_WORDLIST` | Autodetección | Ruta a la wordlist de directorios. |
| `HOPRECON_VHOST_WORDLIST` | Autodetección (SecLists DNS) | Wordlist para vhosts/subdominios. |
| `HOPRECON_DOMAIN` | — | Dominio base para probar vhosts/subdominios (ej. `target.htb`). |
| `HOPRECON_DIR_TOOL` | Primera disponible | Fuerza la herramienta de directorios: `gobuster`, `feroxbuster`, `ffuf`, `wfuzz`, `dirb` o `dirsearch`. |
| `HOPRECON_DIR_TIMEOUT` | `600` | Timeout (s) del fuzzing de directorios principal. |
| `HOPRECON_VHOST_FUZZ_TIMEOUT` | `300` | Timeout (s) del fuzzing de cada vhost. |
| `HOPRECON_MAX_VHOST_FUZZ` | `2` | Número máximo de vhosts a los que fuzzear directorios. |
| `HOPRECON_VHOST_LIMIT` | `2000` | Nombres de la wordlist de vhosts a probar por `Host` header. |
| `HOPRECON_DNS_LIMIT` | `300` | Nombres a resolver por DNS por dominio. |
| `HOPRECON_DNS` | `1` | `0` desactiva el brute force DNS de subdominios. |
| `HOPRECON_FALLBACK_PATHS` | `2000` | Rutas a probar en el sondeo Python si no hay herramienta. |
| `HOPRECON_RAW_MAX_LINES` | `4000` | Líneas máximas que se guardan en `raw/` para herramientas de directorios. |
| `HOPRECON_RECURSE` | `1` | `0` desactiva el fuzzing recursivo de directorios encontrados. |
| `HOPRECON_RECURSE_DEPTH` | `1` | Profundidad máxima del fuzzing recursivo. |
| `HOPRECON_RECURSE_MAX` | `4` | Máximo de directorios a fuzzear por nivel. |
| `HOPRECON_RECURSE_LIMIT` | `1000` | Líneas de la wordlist principal que se usan en recursión. |
| `HOPRECON_RECURSE_WORDLIST` | — | Wordlist propia para recursión (si no, se recorta la principal). |
| `HOPRECON_RECURSE_TIMEOUT` | `240` | Timeout (s) de cada fuzzing recursivo. |
| `HOPRECON_EXTENSIONS` | `php,html,htm,txt,json,bak,old,zip` | Extensiones que se añaden a cada palabra en la recursión y en la pasada de extensiones. Vacío las desactiva. |
| `HOPRECON_EXT_PASS` | `1` | `0` desactiva la pasada de extensiones sobre el sitio principal. |
| `HOPRECON_EXT_LIMIT` | `1500` | Palabras de la wordlist principal que se usan en la pasada de extensiones. |
| `HOPRECON_EXT_TIMEOUT` | `300` | Timeout (s) de la pasada de extensiones principal. |
| `HOPRECON_EXT_MAX_LINES` | `30000` | Líneas máximas de la wordlist ampliada con extensiones. |
| `HOPRECON_PROXY` | `0` | `1` activa el modo máscara (equivale a `--mask`). |
| `HOPRECON_MASK` | `0` | Alias de `HOPRECON_PROXY`. |
| `HOPRECON_PROXYCHAINS_CONFIG` | — | Configuración de proxychains4 (`-f`). En proxychains3 usa `~/.proxychains/proxychains.conf` o `/etc/proxychains.conf`. |
| `HOPRECON_PROXY_NMAP_PORTS` | `--top-ports 1000` en modo máscara | Puertos del fast scan con proxy: `all`, un número (top N) o un rango/lista (`1-1000,22,80`). |
| `HOPRECON_THREADS` | `40` (normal), `10` (modo máscara) | Hilos de las herramientas de directorios/vhosts/DNS. |
| `HOPRECON_PROXY_THREADS` | `10` | Hilos por defecto en modo máscara si no defines `HOPRECON_THREADS`. |
| `HOPRECON_DELAY` | `0` | Delay entre peticiones: segundos (`0.5`) o milisegundos (`500ms`). Se traduce al flag de cada herramienta. |
| `HOPRECON_OS_DETECT` | `0` | `1` fuerza `nmap -O --osscan-limit` solo si `-sV`/`-sC` no identificaron el OS (añade tiempo). |
| `HOPRECON_AD_USERS_FILE` | — | Fichero con usuarios conocidos (uno por línea) para AD/AS-REP; tiene prioridad y equivale a `--users-file`. |
| `HOPRECON_AD_USER_WORDLIST` | Autodetección (SecLists/nmap) | Wordlist de usuarios para AS-REP roasting (`GetNPUsers.py`) si no se pasa `--users-file`/`HOPRECON_AD_USERS_FILE`. |
| `HOPRECON_AD_USER_LIMIT` | `200` | Máximo de usuarios a probar en AS-REP roasting. |
| `HOPRECON_AD_KERB_TIMEOUT` | `120` | Timeout (s) de `GetNPUsers.py`. |
| `HOPRECON_AD_RID_MAX` | `2000` | RID máximo para `lookupsid.py` si se usa como fallback. |
| `HOPRECON_OLLAMA_URL` | `http://localhost:11434/api/generate` | URL completa de la API de Ollama. Tiene prioridad sobre `OLLAMA_HOST`. |
| `OLLAMA_HOST` | — | Alternativa a `HOPRECON_OLLAMA_URL`; acepta `host:puerto` o una URL. |
| `HOPRECON_OLLAMA_MODEL` | El de `lib/ollama_client.py` | Modelo por defecto si no se pasa `--model`. |
| `HOPRECON_OLLAMA_TIMEOUT` | `900` | Timeout (s) de la generación de Ollama. |
| `HOPRECON_OLLAMA_PROGRESS` | `1` | `0` desactiva el indicador de progreso por stderr. |

Orden de preferencia de herramientas de directorios:
`gobuster` → `feroxbuster` → `ffuf` → `wfuzz` → `dirb` → `dirsearch`.

### Modo máscara (proxychains)

Para bug bounties o entornos donde no quieres que tu IP pública haga todas
las peticiones, usa `--mask` (alias `--enmask`/`--anonymize`):

```bash
# Opción 1: configuración por defecto de proxychains
hoprecon 10.10.11.x --mask

# Opción 2: configuración propia (proxychains4)
export HOPRECON_PROXYCHAINS_CONFIG="$HOME/.proxychains/hoprecon.conf"
hoprecon 10.10.11.x --mask

# También por entorno
HOPRECON_PROXY=1 hoprecon 10.10.11.x
```

HopRecon se relanza una sola vez bajo `proxychains4`/`proxychains`, de modo
que también pasan por el proxy las peticiones HTTP que hace Python (no solo
`nmap`, `wfuzz`, `gobuster`, etc.). Requisitos y límites:

- Ten proxychains instalado y una cadena de proxies funcional. HopRecon no
  incluye proxies.
- En `proxychains4` puedes indicar el fichero con
  `HOPRECON_PROXYCHAINS_CONFIG`. En `proxychains3` (el wrapper clásico de
  Kali) se usa `~/.proxychains/proxychains.conf` o `/etc/proxychains.conf`;
  si indicas `HOPRECON_PROXYCHAINS_CONFIG`, HopRecon crea un `HOME` temporal
  con esa configuración para que proxychains3 la use.
- Activa `proxy_dns` en la configuración si quieres que las resoluciones DNS
  también pasen por el proxy (si no, pueden salir por tu resolver habitual).
- Ollama se consulta en un subproceso sin `LD_PRELOAD`, así que el analista
  sigue funcionando aunque proxychains no respete `localnet` (pasa en algunas
  versiones de proxychains3). Aun así, añade `localnet 127.0.0.0/255.0.0.0` y
  `localnet ::1/128` a la config para el resto de servicios locales.
- `nmap` se fuerza a `-sT` (TCP connect) y `-n`; no funciona el SYN raw ni
  `nmap -O` a través de proxychains. Por defecto el fast scan usa
  `--top-ports 1000`; cambia `HOPRECON_PROXY_NMAP_PORTS=all` para `-p-` o
  indica un rango.
- En modo máscara se bajan los hilos a 10 (`HOPRECON_PROXY_THREADS`) y puedes
  añadir `HOPRECON_DELAY=0.5` (o `500ms`) para espaciar peticiones y reducir
  el riesgo de bloqueo/WAF. También puedes fijar `HOPRECON_THREADS`.
- SMB/RPC/LDAP/Kerberos pueden no funcionar a través de un SOCKS genérico;
  si fallan, revisa `raw/` y usa el modo directo para esa parte.
- Si pides `--mask` y no hay proxychains, HopRecon aborta en vez de escanear
  directamente para no filtrar tu IP.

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
con `--model`, con `HOPRECON_OLLAMA_MODEL` o editando `DEFAULT_MODEL`.

El cliente de Ollama ignora `http_proxy`/`https_proxy` (para no mandar
`localhost` a través de un proxy), comprueba `/api/tags` antes de generar
(falla en segundos si Ollama no está), usa streaming para que las
generaciones largas no corten por timeout y, si el modelo pedido no existe,
usa el primer modelo instalado. Si aun así tarda, sube
`HOPRECON_OLLAMA_TIMEOUT` o usa `--no-llm`.

### Salidas

```
./targets/              # dentro del directorio desde el que lanzas el comando
└── <objetivo>/
    ├── state.json      # puertos, OS, AD, hallazgos, vhosts, rutas, candidatos, decisiones e histórico
    ├── raw/            # salida cruda de cada herramienta y sondeos (incluye ad_*.txt)
    └── report.md       # informe final
```

`targets/` está en `.gitignore`. Usa `HOPRECON_TARGETS_DIR` si quieres una
raíz distinta.

### Solución de problemas

- **`enum_http` se salta el target**: ya estaba marcado como hecho en
  `state.json`. Usa `--force-enum` o borra `targets/<objetivo>/state.json`.
- **El fuzzing no encuentra directorios**: comprueba que la web no redirige a
  un vhost; HopRecon detecta el `Location` y reutiliza el `Host` correcto. Si
  el dominio no aparece en la página, pásalo con `--domain target.htb`. Revisa
  también `raw/<herramienta>_<puerto>.txt` y que la wordlist tenga las rutas
  buscadas. Con `--force-enum` repites la enumeración.
- **No encuentra wordlist**: define `HOPRECON_WORDLIST=/ruta/wordlist.txt` y,
  para vhosts, `HOPRECON_VHOST_WORDLIST=/ruta/subdominios.txt`.
- **Falta `gobuster`/`wfuzz`/etc.**: se usa el sondeo HTTP en Python; puedes
  instalar la herramienta que prefieras y forzarla con `HOPRECON_DIR_TOOL`.
- **No hay conexión con Ollama**: revisa `HOPRECON_OLLAMA_URL`/`OLLAMA_HOST` y
  que Ollama esté levantado (`ollama serve`). Si no lo necesitas, usa
  `--no-llm`.
- **Ollama tarda o se queda colgado**: el cliente ya usa streaming y comprueba
  la conexión antes; sube `HOPRECON_OLLAMA_TIMEOUT` (por defecto 900 s), revisa
  que el modelo exista (`ollama list`) o usa un modelo más pequeño con
  `--model`.
- **Una herramienta devuelve rc 127 o error**: HopRecon lo registra en
  `raw/` y en los hallazgos; no se interpreta como resultado válido.
- **No detecta Active Directory**: comprueba que en `state.json` aparezcan los
  puertos LDAP/Kerberos/SMB. Puedes forzar `python3 phases/enum.py <ip>
  --service ad --force` y revisar `raw/ad_summary.txt`, `raw/ad_ldap_*.txt`,
  `raw/ad_rpcclient.txt` y `raw/ad_asrep.txt`. Si el LDAP requiere
  autenticación o el SMB no permite sesión nula, esas consultas anónimas
  fallarán (es normal); HopRecon lo anota y sigue.
- **No aparece el sistema operativo**: `nmap -sV/-sC` no siempre lo identifica.
  Prueba `HOPRECON_OS_DETECT=1` (más lento) o míralo en `raw/nmap_full.txt`.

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
   - **Operating system:** parsed from the `-sV`/`-sC` output itself
     (`Service Info`, `smb-os-discovery`, `ldap-rootdse`, banners) and shown
     in the scan output and report, **without an extra `nmap -O` scan** that
     would slow things down. Export `HOPRECON_OS_DETECT=1` to force it.
2. **Enumeration** (`phases/enum.py`)
   - **HTTP/HTTPS**:
     1. Fetch the homepage (status, headers, title, size, links and detected
        hostnames). Detect whether the IP redirects to a domain/vhost
        (`Location`) and, if so, re-fetch the homepage with `Host: <domain>`
        to enumerate the real site.
     2. `whatweb` and `nikto` when installed (`nikto` with `-vhost` when a
        domain is known).
     3. Calibrate false 404s/wildcards with random paths and filter that
        signature to avoid flooding the report with noise.
     4. Directory/file discovery with the first available tool: `gobuster`,
        `feroxbuster`, `ffuf`, `wfuzz`, `dirb` or `dirsearch`. If none is
        available, fails or there is no wordlist, it falls back to a pure
        Python HTTP probe using common paths. Both the main site and discovered
        vhosts are tested, sending the right `Host` header while always
        connecting to the IP.
     5. Main-site extension pass (`index` -> `index.php`, `backup` ->
        `backup.zip`, etc.) and recursive fuzzing of interesting directories
        found (`/panel`, `/uploads`, APIs, etc.) with a reduced wordlist
        augmented with extensions. This avoids stopping at extensionless names
        or the web root. Controlled by `HOPRECON_EXT*` and `HOPRECON_RECURSE*`.
     6. Vhost/subdomain discovery through the `Host` header against the IP,
        using a SecLists DNS wordlist when available and comparing against the
        baseline response **and random vhosts** (so the default vhost is not
        reported as a finding). It then tries DNS subdomain resolution for
        detected domains or `--domain`.
   - **SMB**: `enum4linux-ng` (or `enum4linux`) and `smbclient -L`.
   - **Active Directory** (`enum_ad`): enabled automatically when AD
     indicators are present (LDAP 389/636/3268/3269, Kerberos 88/464 or an SMB
     / Windows domain). Without credentials it tries:
     - Anonymous LDAP RootDSE (`ldapsearch`, falling back to
       `nmap --script ldap-rootdse`) to get the domain, base DN, DC/hostname
       and confirm AD.
     - Anonymous LDAP queries for users, groups and computers when the server
       allows them.
     - Anonymous SMB/RPC: `rpcclient` (`srvinfo`, `querydominfo`,
       `enumdomusers`, `enumdomgroups`), impacket `lookupsid.py` as fallback,
       and parsing of the `enum4linux`/`smbclient` output already collected
       (including SMB shares).
     - **AS-REP Roasting** without credentials using impacket
       `GetNPUsers.py` when Kerberos is open and a domain/user list is known.
       If you already know usernames, pass them with `--users-file users.txt`
       (or `HOPRECON_AD_USERS_FILE`): they are tried first (`DOMAIN\user`,
       `user@domain`, `user:pass` and `#` comments are normalized) and the
       option applies to every orchestrator target.
     - SMB signing status (`smb2-security-mode`) with a weak-signing finding.
     You can also force it with `--service ad`.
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
   - Adds a **deterministic web analysis** (directories to recurse, 200 files,
     401/403 paths, suggested fuzzing commands and vhost status) that is
     generated even if the LLM answer is short or unavailable.

`--auto` mode: after the initial recon, it chains whatever the analyst
recommends (recon/enum/exploit_search) until `report`/`manual_review` or until
`MAX_AUTO_ITERATIONS` (6) is reached. It avoids repeating actions. It never
launches exploits on its own.

### What it does and does not do

**It does:**

- Port/version recon with nmap, including OS detection from `-sV`/`-sC`
  (no extra scan).
- Deterministic per-service enumeration.
- Unauthenticated Active Directory enumeration (anonymous LDAP, SMB/RPC,
  users/groups/computers, SMB shares, AS-REP roasting and SMB signing).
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
| SMB | `enum4linux-ng`/`enum4linux`, `smbclient`, `rpcclient` | Skipped and recorded |
| Active Directory | `ldapsearch`, `rpcclient`, `smbclient`, impacket (`GetNPUsers.py`, `lookupsid.py`), nmap NSE scripts | Missing pieces are skipped and recorded |
| Operating system | `nmap -sV/-sC` (optional `nmap -O` with `HOPRECON_OS_DETECT=1`) | Inferred from banners when possible |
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

There are no Python dependencies to install. To use it as a command from any
directory, symlink the `hoprecon` launcher into your `PATH`:

```bash
sudo ln -sf "$(pwd)/hoprecon" /usr/local/bin/hoprecon
# or, if you prefer /bin:
sudo ln -sf "$(pwd)/hoprecon" /bin/hoprecon
```

The launcher resolves its own real path, so you can move or symlink it without
breaking the `lib/` and `phases/` imports.

### Using HopRecon inside the `hop_lab` container (Docker)

The lab project (`Lab/dockerfile`) already mounts two volumes:

- `HOP_HOME` → `/home/kali`: your working folder; `targets/` is created there.
- `HOP_TOOLS` → `/tools`: folder for your own tools.

On container start and every time `Hop_Lab_Manager.py` opens a shell,
`hop-tools-init` runs and symlinks everything it finds in `/tools` into
`/usr/local/bin`. No image rebuild or container patching needed: just put the
HopRecon repo inside the host `HOP_TOOLS` folder (defined in
`Lab/dockerfile/.env`):

```bash
# On the host, inside HOP_TOOLS (for example ~/Descargas/tools)
git clone https://github.com/HopGD/hoprecon.git
# or copy your local checkout:
cp -a /path/to/hoprecon ~/Descargas/tools/hoprecon
```

The whole repo must live inside `/tools/hoprecon` (`orchestrator.py`, `lib/`,
`phases/` and the `hoprecon` launcher). A host symlink pointing outside the
mounted folder will not resolve inside the container; if you prefer linking,
also mount that path or point `HOP_TOOLS` at the folder containing the repo.

Inside the container:

```bash
cd /home/kali
hoprecon 10.129.143.231
```

Results are written to `./targets/10.129.143.231/` in the directory you launch
the command from — `/home/kali/targets/...` inside the container, which appears
under `HOP_HOME` on the host.

If you add the repo while the container is already running, open a new shell
from the menu (or run `hop-tools-init` inside the container) and `hoprecon`
will be in `PATH`. If you use a custom container instead of the lab, mount the
repo at `/tools/hoprecon` and link `hoprecon/hoprecon` into `/usr/local/bin`
(or add `/tools/hoprecon` to `PATH`).

**Ollama with the lab:** the container uses `network_mode: host`, so
`localhost:11434` inside the container is your host and Ollama works out of the
box. With a non-host-network container, export
`HOPRECON_OLLAMA_URL=http://host.docker.internal:11434/api/generate` (or the
gateway IP) or run HopRecon with `--no-llm`.

### Quick start

```bash
# Full fixed pipeline
hoprecon 10.10.11.x
# equivalent: python3 orchestrator.py 10.10.11.x

# Multiple IPs / hosts
hoprecon 10.10.11.x 10.10.11.y

# Target list from a file (one per line, # for comments)
hoprecon -f targets.txt

# Comma-separated list
hoprecon 10.10.11.1,10.10.11.2

# Analyst-driven automatic mode
hoprecon 10.10.11.x --auto

# Without Ollama (do not wait for the analyst)
hoprecon 10.10.11.x --no-llm

# Re-run enumeration even if it was already marked as done
hoprecon 10.10.11.x --force-enum

# Base domain for vhosts/subdomains (typical on HTB)
hoprecon 10.10.11.x --domain target.htb

# Choose an Ollama model
hoprecon 10.10.11.x --model llama3

# Force a tool and a specific wordlist
HOPRECON_DIR_TOOL=gobuster HOPRECON_WORDLIST=/path/wordlist.txt \
  hoprecon 10.10.11.x --force-enum

# Known username list for AD/AS-REP (applies to every target)
hoprecon 10.10.11.x --users-file users.txt

# Run only AD enumeration with your user list
python3 phases/enum.py 10.10.11.x --service ad --users-file users.txt --force

# Mask traffic with proxychains (configure it first)
hoprecon 10.10.11.x --mask
# aliases: --enmask, --anonymize
```

**Where results go:** `./targets/<target>/` in the directory you run
`hoprecon` from, not inside the repository directory. That way you can run it
from `/home/kali/HTB/50/34` and keep that `targets/` there, and from another
directory keep a separate `targets/`. Override the root with
`HOPRECON_TARGETS_DIR=/path/to/targets`.

### CLI reference

#### `orchestrator.py`

```bash
hoprecon <ip|host> [<ip|host> ...] [options]
# or: python3 orchestrator.py <ip|host> [<ip|host> ...] [options]
```

| Option | Description |
|---|---|
| `targets ...` | One or more IPs/hosts, a comma-separated list or a path to a file. |
| `-f`, `--targets-file` | File with one target per line (lines starting with `#` are ignored). May be repeated. |
| `--auto` | Automatically chain the phases recommended by the analyst. |
| `--force-enum` | Re-run enumeration even if already completed in state. |
| `--model MODEL` | Ollama model to use. Defaults to `lib/ollama_client.py` or `HOPRECON_OLLAMA_MODEL`. |
| `--no-llm` | Skip Ollama; run recon/enum/exploit_search/report and stop. |
| `--domain DOMAIN` | Base domain for vhost/subdomain testing (e.g. `target.htb`). Equivalent to `HOPRECON_DOMAIN`. |
| `--users-file FILE` / `--userlist FILE` | Known usernames file (one per line) for AD/AS-REP. Applies to every target. Equivalent to `HOPRECON_AD_USERS_FILE`. |
| `--mask` / `--enmask` / `--anonymize` | Relaunch HopRecon under proxychains to mask your IP. Requires proxychains and a configured chain. Forces `nmap -sT`. |
| `-h`, `--help` | Show help. |

#### `phases/recon.py`

```bash
python3 phases/recon.py <ip>
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `--mask` / `--enmask` / `--anonymize` | Relaunch under proxychains to mask the IP. |
| `-h`, `--help` | Show help. |

#### `phases/enum.py`

```bash
python3 phases/enum.py <ip> [--service SERVICE] [--port PORT] [--force] [--domain DOMAIN] [--users-file FILE] [--mask]
```

| Option | Description |
|---|---|
| `ip` | Target IP. Required. |
| `--service SERVICE` | Enumerate only that service (`http`, `https`, `smb`, `ftp`, `ad`, etc.). `http` includes HTTPS; `ldap`/`kerberos` are aliases for `ad`. If omitted, enumerate all and run AD when indicators are present. |
| `--port PORT` | Enumerate only that port. |
| `--force` | Re-run enumeration even if already marked as done. |
| `--domain DOMAIN` | Base domain for vhosts/subdomains. |
| `--users-file FILE` / `--userlist FILE` | Known usernames file (one per line) for AD/AS-REP. Equivalent to `HOPRECON_AD_USERS_FILE`. |
| `--mask` / `--enmask` / `--anonymize` | Relaunch under proxychains to mask the IP. |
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
| `HOPRECON_TARGETS_DIR` | `./targets` (CWD) | Root where each target folder is created. |
| `HOPRECON_WORDLIST` | Auto-detect | Path to the directory wordlist. |
| `HOPRECON_VHOST_WORDLIST` | Auto-detect (SecLists DNS) | Wordlist for vhosts/subdomains. |
| `HOPRECON_DOMAIN` | — | Base domain for vhost/subdomain testing (e.g. `target.htb`). |
| `HOPRECON_DIR_TOOL` | First available | Force the directory tool: `gobuster`, `feroxbuster`, `ffuf`, `wfuzz`, `dirb` or `dirsearch`. |
| `HOPRECON_DIR_TIMEOUT` | `600` | Main directory fuzzing timeout (s). |
| `HOPRECON_VHOST_FUZZ_TIMEOUT` | `300` | Per-vhost directory fuzzing timeout (s). |
| `HOPRECON_MAX_VHOST_FUZZ` | `2` | Maximum number of vhosts to fuzz for directories. |
| `HOPRECON_VHOST_LIMIT` | `2000` | Vhost wordlist names to test via `Host` header. |
| `HOPRECON_DNS_LIMIT` | `300` | Names to resolve by DNS per domain. |
| `HOPRECON_DNS` | `1` | `0` disables DNS subdomain brute force. |
| `HOPRECON_FALLBACK_PATHS` | `2000` | Paths to probe in the Python fallback when no tool is available. |
| `HOPRECON_RAW_MAX_LINES` | `4000` | Maximum lines saved to `raw/` for directory tools. |
| `HOPRECON_RECURSE` | `1` | `0` disables recursive fuzzing of discovered directories. |
| `HOPRECON_RECURSE_DEPTH` | `1` | Maximum recursion depth. |
| `HOPRECON_RECURSE_MAX` | `4` | Maximum directories to fuzz per level. |
| `HOPRECON_RECURSE_LIMIT` | `1000` | Lines from the main wordlist used for recursion. |
| `HOPRECON_RECURSE_WORDLIST` | — | Custom recursion wordlist (otherwise the main one is truncated). |
| `HOPRECON_RECURSE_TIMEOUT` | `240` | Timeout (s) for each recursive fuzz run. |
| `HOPRECON_EXTENSIONS` | `php,html,htm,txt,json,bak,old,zip` | Extensions appended to each word in recursion and in the main extension pass. Empty disables them. |
| `HOPRECON_EXT_PASS` | `1` | `0` disables the main-site extension pass. |
| `HOPRECON_EXT_LIMIT` | `1500` | Main wordlist words used in the extension pass. |
| `HOPRECON_EXT_TIMEOUT` | `300` | Timeout (s) for the main extension pass. |
| `HOPRECON_EXT_MAX_LINES` | `30000` | Maximum lines of the extension-augmented wordlist. |
| `HOPRECON_PROXY` | `0` | `1` enables mask mode (same as `--mask`). |
| `HOPRECON_MASK` | `0` | Alias of `HOPRECON_PROXY`. |
| `HOPRECON_PROXYCHAINS_CONFIG` | — | proxychains4 config file (`-f`). With proxychains3 use `~/.proxychains/proxychains.conf` or `/etc/proxychains.conf`. |
| `HOPRECON_PROXY_NMAP_PORTS` | `--top-ports 1000` in mask mode | Fast-scan ports with proxy: `all`, a number (top N) or a range/list (`1-1000,22,80`). |
| `HOPRECON_THREADS` | `40` (normal), `10` (mask mode) | Directory/vhost/DNS tool threads. |
| `HOPRECON_PROXY_THREADS` | `10` | Default threads in mask mode if `HOPRECON_THREADS` is not set. |
| `HOPRECON_DELAY` | `0` | Delay between requests: seconds (`0.5`) or milliseconds (`500ms`). Mapped to each tool's flag. |
| `HOPRECON_OS_DETECT` | `0` | `1` forces `nmap -O --osscan-limit` only when `-sV`/`-sC` did not identify the OS (adds time). |
| `HOPRECON_AD_USERS_FILE` | — | Known usernames file (one per line) for AD/AS-REP; takes priority and is equivalent to `--users-file`. |
| `HOPRECON_AD_USER_WORDLIST` | Auto-detect (SecLists/nmap) | Username wordlist for AS-REP roasting (`GetNPUsers.py`) when `--users-file`/`HOPRECON_AD_USERS_FILE` is not set. |
| `HOPRECON_AD_USER_LIMIT` | `200` | Maximum number of usernames to test for AS-REP roasting. |
| `HOPRECON_AD_KERB_TIMEOUT` | `120` | `GetNPUsers.py` timeout (s). |
| `HOPRECON_AD_RID_MAX` | `2000` | Maximum RID for `lookupsid.py` when used as fallback. |
| `HOPRECON_OLLAMA_URL` | `http://localhost:11434/api/generate` | Full Ollama API URL. Takes precedence over `OLLAMA_HOST`. |
| `OLLAMA_HOST` | — | Alternative to `HOPRECON_OLLAMA_URL`; accepts `host:port` or a URL. |
| `HOPRECON_OLLAMA_MODEL` | `lib/ollama_client.py` default | Default model when `--model` is not passed. |
| `HOPRECON_OLLAMA_TIMEOUT` | `900` | Ollama generation timeout (s). |
| `HOPRECON_OLLAMA_PROGRESS` | `1` | `0` disables the stderr progress indicator. |

Directory tool preference order:
`gobuster` → `feroxbuster` → `ffuf` → `wfuzz` → `dirb` → `dirsearch`.

### Mask mode (proxychains)

For bug bounties or environments where you do not want your public IP to
make every request, use `--mask` (aliases `--enmask`/`--anonymize`):

```bash
# Option 1: proxychains default config
hoprecon 10.10.11.x --mask

# Option 2: custom config (proxychains4)
export HOPRECON_PROXYCHAINS_CONFIG="$HOME/.proxychains/hoprecon.conf"
hoprecon 10.10.11.x --mask

# Or via environment
HOPRECON_PROXY=1 hoprecon 10.10.11.x
```

HopRecon relaunches itself once under `proxychains4`/`proxychains`, so the
HTTP requests made by Python go through the proxy too (not only `nmap`,
`wfuzz`, `gobuster`, etc.). Requirements and limits:

- proxychains must be installed and a working proxy chain configured.
  HopRecon does not ship proxies.
- With `proxychains4` use `HOPRECON_PROXYCHAINS_CONFIG` to select the file.
  With `proxychains3` (the classic Kali wrapper) use
  `~/.proxychains/proxychains.conf` or `/etc/proxychains.conf`; if you set
  `HOPRECON_PROXYCHAINS_CONFIG`, HopRecon creates a temporary `HOME` with that
  config so proxychains3 uses it.
- Enable `proxy_dns` in the config if you want DNS lookups to go through the
  proxy too (otherwise they may use your normal resolver).
- Ollama is queried from a subprocess without `LD_PRELOAD`, so the analyst
  keeps working even if proxychains ignores `localnet` (some proxychains3
  builds do). Still, add `localnet 127.0.0.0/255.0.0.0` and
  `localnet ::1/128` to the config for other local services.
- `nmap` is forced to `-sT` (TCP connect) and `-n`; raw SYN and `nmap -O`
  do not work through proxychains. The fast scan defaults to
  `--top-ports 1000`; set `HOPRECON_PROXY_NMAP_PORTS=all` for `-p-` or pass a
  range.
- Mask mode lowers threads to 10 (`HOPRECON_PROXY_THREADS`), and you can add
  `HOPRECON_DELAY=0.5` (or `500ms`) to space out requests and reduce the risk
  of blocking/WAF. You can also set `HOPRECON_THREADS`.
- SMB/RPC/LDAP/Kerberos may not work through a generic SOCKS proxy; check
  `raw/` and use direct mode for that part if needed.
- If you request `--mask` and proxychains is missing, HopRecon aborts instead
  of scanning directly so your IP is not leaked.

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
`--model`, `HOPRECON_OLLAMA_MODEL` or by editing `DEFAULT_MODEL`.

The Ollama client ignores `http_proxy`/`https_proxy` (so `localhost` is not
sent through a proxy), checks `/api/tags` before generating (fails in seconds
if Ollama is unreachable), uses streaming so long generations do not hit a
read timeout and falls back to the first installed model when the requested
one does not exist. If it still takes too long, raise
`HOPRECON_OLLAMA_TIMEOUT` or use `--no-llm`.

### Output

```
./targets/              # inside the directory you launch the command from
└── <target>/
    ├── state.json      # ports, OS, AD, findings, vhosts, paths, candidates, decisions and history
    ├── raw/            # raw output from every tool and probe (includes ad_*.txt)
    └── report.md       # final report
```

`targets/` is listed in `.gitignore`. Use `HOPRECON_TARGETS_DIR` for a
different root.

### Troubleshooting

- **`enum_http` is skipped**: it was already marked as done in `state.json`.
  Use `--force-enum` or delete `targets/<target>/state.json`.
- **Fuzzing finds no directories**: check whether the site redirects to a
  vhost; HopRecon detects the `Location` and reuses the right `Host` header.
  If the domain does not appear in the page, pass `--domain target.htb`. Also
  check `raw/<tool>_<port>.txt` and that the wordlist contains the paths you
  expect. Use `--force-enum` to rerun enumeration.
- **No wordlist found**: set `HOPRECON_WORDLIST=/path/wordlist.txt` and, for
  vhosts, `HOPRECON_VHOST_WORDLIST=/path/subdomains.txt`.
- **`gobuster`/`wfuzz`/etc. missing**: the Python HTTP probe is used; install
  your preferred tool and force it with `HOPRECON_DIR_TOOL`.
- **Cannot reach Ollama**: check `HOPRECON_OLLAMA_URL`/`OLLAMA_HOST` and make
  sure Ollama is running (`ollama serve`). If you do not need it, use
  `--no-llm`.
- **Ollama is slow or hangs**: the client already streams and pre-checks
  connectivity; raise `HOPRECON_OLLAMA_TIMEOUT` (default 900 s), check that the
  model exists (`ollama list`) or use a smaller model with `--model`.
- **A tool returns rc 127 or an error**: HopRecon records it in `raw/` and in
  the findings; it is not treated as valid output.
- **Active Directory is not detected**: check that `state.json` lists the
  LDAP/Kerberos/SMB ports. You can force `python3 phases/enum.py <ip>
  --service ad --force` and inspect `raw/ad_summary.txt`,
  `raw/ad_ldap_*.txt`, `raw/ad_rpcclient.txt` and `raw/ad_asrep.txt`. If LDAP
  requires authentication or SMB disallows null sessions, those anonymous
  queries will fail (that is expected); HopRecon records it and moves on.
- **The OS is not shown**: `nmap -sV/-sC` does not always identify it. Try
  `HOPRECON_OS_DETECT=1` (slower) or check `raw/nmap_full.txt`.

---

## Estructura / Layout

```
hoprecon/
├── hoprecon               # launcher script / lanzador para el PATH
├── orchestrator.py        # entry point / punto de entrada
├── analyst.py             # Ollama analyst / analista LLM
├── phases/
│   ├── recon.py           # nmap recon
│   ├── enum.py            # service + web enumeration
│   ├── exploit_assist.py  # public exploit search / manual MSF run
│   └── report.py          # Markdown report
├── lib/
│   ├── exec_cmd.py        # command execution in current environment
│   ├── state.py           # per-target JSON state (targets root = CWD)
│   └── ollama_client.py   # minimal Ollama client (streaming, no proxy)
└── targets/               # generated in the CWD you launch from (gitignored)
```
