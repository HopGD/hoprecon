#!/usr/bin/env python3
"""
Fase 2: Enumeración por servicio. Dado el state.json que dejó recon.py,
decide deterministamente (sin LLM) qué herramientas y comprobaciones tocar
según el puerto/servicio, y las ejecuta en el entorno actual.

Para HTTP/HTTPS hace, en este orden:
  1. Descarga la home (status, cabeceras, título, tamaño, hostnames/enlaces)
     y detecta si la IP redirige a un dominio/vhost (Location). Si es así,
     vuelve a pedir la home con `Host: <dominio>` para enumerar el sitio real.
  2. whatweb / nikto si están instalados.
  3. Calibra falsos 404/wildcards (pide rutas aleatorias y guarda su firma).
  4. Descubrimiento de directorios/ficheros (gobuster, feroxbuster, ffuf,
     wfuzz, dirb o dirsearch), filtrando la firma del wildcard. Si no hay
     herramienta, falla o no hay wordlist, usa un sondeo HTTP en Python.
  5. Descubrimiento de vhosts/subdominios por cabecera Host contra la IP,
     usando una wordlist de DNS si existe y comparando contra la respuesta
     base y contra vhosts aleatorios (para no marcar el vhost por defecto).
  6. Resolución DNS de subdominios para los dominios detectados.
  7. Fuzzing de directorios en los vhosts/subdominios encontrados, enviando
     el `Host` correcto pero conectando siempre a la IP.

Solo cuando esta fase termina se pasa a la búsqueda de exploits/CVEs.

Uso directo:
    python3 phases/enum.py 10.10.11.x            # enumera TODOS los servicios detectados
    python3 phases/enum.py 10.10.11.x --service http --port 80   # solo uno
    python3 phases/enum.py 10.10.11.x --service ad --users-file users.txt --force
"""

from __future__ import annotations

import sys

# Al ejecutar `phases/<script>.py` directamente, Python pone `phases/` en
# sys.path[0], donde existe enum.py y "enum" tendería a tapar al módulo
# estándar `enum` (que usa argparse/re). Lo sustituimos por la raíz.
if sys.path and sys.path[0].replace("\\", "/").endswith("/phases"):
    _phases_dir = sys.path.pop(0)
    sys.path.insert(0, _phases_dir.rsplit("/", 1)[0])
else:
    _here = __file__.replace("\\", "/").rsplit("/", 1)[0]
    sys.path.insert(0, _here.rsplit("/", 1)[0])

from pathlib import Path

import argparse
import base64
import ftplib
import glob
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

from lib import loot, proxy, secrets, state as st
from lib.exec_cmd import find_first_file, quote, run_command, tool_available

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/quickhits.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/root/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/home/kali/wordlists/dirbuster/directory-list-2.3-medium.txt",
]

VHOST_WORDLIST_CANDIDATES = [
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
    "/usr/share/seclists/Discovery/DNS/dns-Jhaddix.txt",
    "/usr/share/seclists/Discovery/DNS/namelist.txt",
    "/usr/share/seclists/Discovery/DNS/fierce-hostlist.txt",
    "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
]

# Lista mínima de rutas comunes para el fallback en Python cuando no hay
# gobuster/ffuf/etc. o no hay wordlist instalada.
FALLBACK_PATHS = [
    "robots.txt", "sitemap.xml", ".git/HEAD", ".env", "admin", "admin/", "login",
    "login.php", "index.php", "phpinfo.php", "info.php", "server-status",
    "wp-admin", "wp-login.php", "wp-content", "wp-json", "api", "api/",
    "v1", "v2", "graphql", "graphql/", "swagger", "swagger-ui.html", "docs",
    "documentation", "backup", "backup.zip", "backups", "config", "config.php",
    "uploads", "upload", "files", "static", "assets", "images", "js", "css",
    "cgi-bin", "cgi-bin/", "test", "dev", "staging", "old", "tmp", "temp",
    "private", "secret", "portal", "dashboard", "console", "manager", "manage",
    "health", "status", "metrics", "actuator", "actuator/health", "debug",
    "user", "users", "account", "register", "signup", "logout", "search",
    "contact", "about", "help", "support", "blog", "news", "shop", "store",
    "app", "application", "site", "web", "mail", "webmail", "cpanel",
    "phpmyadmin", "pma", "mysql", "db", "database", "ftp", "git", "svn",
    "jenkins", "jira", "confluence", "grafana", "kibana", "prometheus",
    "elasticsearch", "k8s", "kubernetes", "docker", "registry", "vpn",
    "internal", "intranet", "corp", "local", "beta", "demo", "sandbox",
    "dashboard/", "administrator", "admin.php", "login.html", "register.php",
    "upload.php", "shell.php", "xmlrpc.php", "readme.html", "license.txt",
]

VHOST_NAMES = [
    "www", "admin", "dev", "test", "staging", "stage", "api", "app", "blog",
    "mail", "webmail", "vpn", "internal", "intranet", "portal", "git", "gitlab",
    "jenkins", "ci", "cdn", "static", "assets", "shop", "store", "forum",
    "wiki", "docs", "beta", "demo", "sandbox", "secure", "sso", "auth",
    "login", "dashboard", "panel", "manage", "manager", "db", "dbadmin",
    "sql", "monitor", "monitoring", "metrics", "graphql", "upload", "files",
    "backup", "old", "new", "test1", "test2", "qa", "prod", "production",
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9._-]+)", re.I)
PROTO_REL_HOST_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']//([A-Za-z0-9._-]+)""", re.I)
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
IGNORED_HOSTS = {
    "w3.org", "www.w3.org", "schemas.xmlsoap.org", "google.com", "googleapis.com",
    "gstatic.com", "cloudflare.com", "jquery.com", "bootstrapcdn.com",
}
COMMON_DOMAINS = {"localhost", "local", "localdomain"}

DIR_TOOL_ORDER = ("gobuster", "feroxbuster", "ffuf", "wfuzz", "dirb", "dirsearch")

RECURSE_STATUSES = {200, 204, 301, 302, 307, 401, 403}
RECURSE_SKIP_DIRS = {
    "css", "js", "images", "img", "static", "assets", "fonts", "media",
    "icons", "styles", "scripts", "server-status", "server-info", "health",
    "status",
}

AD_PORTS = {88, 389, 464, 636, 3268, 3269}
AD_SERVICES = {"kerberos-sec", "kerberos", "kpasswd", "ldap", "ldaps", "ldapssl"}
NON_AD_DOMAINS = {"", "WORKGROUP", "LOCAL", "LOCALDOMAIN"}
AD_USER_WORDLIST_CANDIDATES = [
    "/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
    "/usr/share/seclists/Usernames/cirt-default-usernames.txt",
    "/usr/share/nmap/nselib/data/usernames.lst",
    "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt",
]
AD_BUILTIN_USERS = [
    "administrator", "guest", "krbtgt", "admin", "user", "test", "guest1",
    "svc", "service", "sqlsvc", "backup", "web", "www", "ldap", "dns",
    "domainadmin", "operator", "helpdesk", "support", "it", "sysadmin",
]


# ---------------------------------------------------------------------------
# Utilidades de configuración / wordlists
# ---------------------------------------------------------------------------

def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _threads() -> int:
    """Hilos de las herramientas. En modo máscara baja por defecto a 10."""
    raw = os.environ.get("HOPRECON_THREADS", "").strip()
    if raw.isdigit():
        return max(1, int(raw))
    if proxy.active():
        raw = os.environ.get("HOPRECON_PROXY_THREADS", "10").strip()
        return max(1, int(raw)) if raw.isdigit() else 10
    return 40


def _delay_seconds() -> float:
    """Delay entre peticiones. Acepta segundos (`0.5`) o milisegundos (`500ms`)."""
    raw = os.environ.get("HOPRECON_DELAY", "").strip().lower()
    if not raw:
        return 0.0
    try:
        if raw.endswith("ms"):
            return max(0.0, float(raw[:-2]) / 1000.0)
        return max(0.0, float(raw))
    except ValueError:
        return 0.0


def _delay_opt(tool: str) -> str:
    """Flag de delay específico de cada herramienta, si se pidió HOPRECON_DELAY."""
    delay = _delay_seconds()
    if delay <= 0:
        return ""
    ms = max(1, int(delay * 1000))
    if tool == "gobuster":
        return f" --delay {ms}ms"
    if tool == "feroxbuster":
        return f" --rate-limit {max(1, int(1 / delay))}"
    if tool == "ffuf":
        return f" -p {delay}"
    if tool == "wfuzz":
        return f" -s {delay}"
    if tool == "dirb":
        return f" -z {ms}"
    if tool == "dirsearch":
        return f" --delay={delay}"
    return ""


def _resolve_wordlist() -> str | None:
    env = os.environ.get("HOPRECON_WORDLIST", "").strip()
    candidates = ([env] if env else []) + WORDLIST_CANDIDATES
    return find_first_file(candidates)


def _resolve_vhost_wordlist() -> str | None:
    env = os.environ.get("HOPRECON_VHOST_WORDLIST", "").strip()
    candidates = ([env] if env else []) + VHOST_WORDLIST_CANDIDATES
    return find_first_file(candidates)


def _read_wordlist(path: str | None, limit: int) -> list[str]:
    if not path:
        return []
    items: list[str] = []
    try:
        with open(path, "r", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                items.append(line)
                if len(items) >= limit:
                    break
    except OSError:
        return []
    return items


def _tool_wordlist(path: str) -> str:
    """Copia la wordlist sin comentarios ni líneas vacías para herramientas externas.

    wfuzz/ffuf/etc. no ignoran las líneas que empiezan por '#': las mandan como
    payload y pueden generar falsos positivos. Reutilizamos la copia mientras
    la wordlist original no cambie.
    """
    try:
        info = os.stat(path)
    except OSError:
        return path
    key = hashlib.sha1(
        f"{os.path.abspath(path)}:{info.st_mtime_ns}:{info.st_size}".encode()
    ).hexdigest()[:16]
    cache_dir = os.path.join(tempfile.gettempdir(), "hoprecon-wordlists")
    clean_path = os.path.join(cache_dir, f"{key}.txt")
    if os.path.exists(clean_path):
        return clean_path
    try:
        os.makedirs(cache_dir, exist_ok=True)
        tmp = f"{clean_path}.{os.getpid()}.tmp"
        with open(path, "r", errors="replace") as src, open(tmp, "w", encoding="utf-8") as dst:
            for line in src:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                dst.write(line + "\n")
        os.replace(tmp, clean_path)
        return clean_path
    except OSError:
        return path


def _extensions() -> list[str]:
    raw = os.environ.get(
        "HOPRECON_EXTENSIONS", "php,html,htm,txt,json,bak,old,zip"
    ).strip()
    if not raw:
        return []
    return [e.strip().lstrip(".") for e in raw.split(",") if e.strip()]


def _extension_wordlist(
    path: str,
    limit: int,
    extensions: list[str] | None = None,
) -> str:
    """Wordlist ampliada: cada palabra, sola y con cada extensión.

    Se usa para recursión y para la pasada de extensiones del sitio principal.
    Así una misma herramienta (wfuzz, gobuster, etc.) encuentra tanto
    subdirectorios (`admin/`) como ficheros (`index.php`, `backup.zip`).
    """
    clean = _tool_wordlist(path)
    exts = [e for e in (extensions if extensions is not None else _extensions()) if e]
    if limit <= 0:
        limit = 1000
    max_lines = _env_int("HOPRECON_EXT_MAX_LINES", 30000)
    try:
        info = os.stat(clean)
    except OSError:
        return clean
    key = hashlib.sha1(
        (
            f"{os.path.abspath(clean)}:{info.st_mtime_ns}:{info.st_size}:"
            f"{limit}:{','.join(exts)}:{max_lines}"
        ).encode()
    ).hexdigest()[:16]
    cache_dir = os.path.join(tempfile.gettempdir(), "hoprecon-wordlists")
    out = os.path.join(cache_dir, f"{key}-ext.txt")
    if os.path.exists(out):
        return out
    try:
        os.makedirs(cache_dir, exist_ok=True)
        tmp = f"{out}.{os.getpid()}.tmp"
        written = 0
        with open(clean, "r", errors="replace") as src, open(tmp, "w", encoding="utf-8") as dst:
            for i, line in enumerate(src):
                if i >= limit or written >= max_lines:
                    break
                word = line.strip()
                if not word:
                    continue
                dst.write(word + "\n")
                written += 1
                # Si la palabra ya trae extensión, no le añadimos más.
                if "." in word:
                    continue
                for ext in exts:
                    if written >= max_lines:
                        break
                    dst.write(f"{word}.{ext}\n")
                    written += 1
        os.replace(tmp, out)
        return out
    except OSError:
        return clean


def _resolve_dir_tool() -> tuple[str | None, str | None]:
    """Devuelve (herramienta, aviso). Permite forzar con HOPRECON_DIR_TOOL."""
    preferred = os.environ.get("HOPRECON_DIR_TOOL", "").strip().lower()
    if preferred:
        if tool_available(preferred):
            return preferred, None
        return None, f"HOPRECON_DIR_TOOL={preferred} pero no está instalado"
    for tool in DIR_TOOL_ORDER:
        if tool_available(tool):
            return tool, None
    return None, None


def _service_key(service: str) -> str:
    s = (service or "").strip().lower()
    if s in ("https", "ssl/http", "https-alt"):
        return "https"
    if s in ("http", "http-proxy", "http-alt"):
        return "http"
    if s in ("smb", "microsoft-ds", "netbios-ssn"):
        return "smb"
    if s in ("ldap", "ldaps", "ldapssl"):
        return "ldap"
    if s in ("kerberos-sec", "kerberos", "kpasswd"):
        return "kerberos"
    if s == "ftp":
        return "ftp"
    return s


def _note_missing(s: dict, label: str, tool: str, purpose: str) -> None:
    st.add_finding(
        s, label,
        f"Herramienta '{tool}' no disponible; se omite {purpose}",
        severity="low",
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _clean(text: str) -> str:
    text = ANSI_RE.sub("", text or "")
    return text.replace("\r\n", "\n").replace("\r", "\n")


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib)
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _http_opener(follow_redirects: bool = True):
    ctx = ssl._create_unverified_context()
    handlers = [
        urllib.request.ProxyHandler({}),  # ignorar http_proxy/https_proxy
        urllib.request.HTTPSHandler(context=ctx),
    ]
    if not follow_redirects:
        handlers.append(_NoRedirect())
    return urllib.request.build_opener(*handlers)


def _http_get(
    url: str,
    headers: dict | None = None,
    timeout: int = 10,
    limit: int = 200000,
    follow_redirects: bool = True,
):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "HopRecon/1.0", **(headers or {})},
    )
    try:
        with _http_opener(follow_redirects).open(req, timeout=timeout) as resp:
            body = resp.read(limit)
            return resp.status, dict(resp.headers.items()), body.decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, dict(e.headers.items()) if e.headers else {}, body, None
    except Exception as e:
        return None, {}, "", str(e)


def _host_headers(host: str | None) -> dict:
    return {"Host": host} if host else {}


def _fetch_web(base_url: str, host_header: str | None, timeout: int = 15):
    """Pide una URL y sigue redirecciones *contra la misma IP*.

    Esto es clave para HTB: si `http://10.10.11.1/` redirige a
    `http://target.htb/login`, no intentamos resolver target.htb por DNS
    (puede no existir); seguimos conectando a la IP y mandando
    `Host: target.htb`.
    """
    status, headers, body, err = _http_get(
        base_url,
        headers=_host_headers(host_header),
        timeout=timeout,
        follow_redirects=False,
    )
    for _ in range(3):
        if err is not None or status not in (301, 302, 303, 307, 308):
            break
        location = _header(headers, "Location")
        if not location:
            break
        next_url = urljoin(base_url.rstrip("/") + "/", location)
        parsed = urlparse(next_url)
        path = parsed.path or "/"
        target = base_url.rstrip("/") + path
        if parsed.query:
            target += "?" + parsed.query
        status, headers, body, err = _http_get(
            target,
            headers=_host_headers(host_header),
            timeout=timeout,
            follow_redirects=False,
        )
    return status, headers, body, err


def _header(headers: dict, name: str) -> str:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return str(v)
    return ""


def _extract_title(body: str) -> str:
    m = TITLE_RE.search(body or "")
    if not m:
        return ""
    return " ".join(m.group(1).split())[:200]


def _extract_hostnames(body: str, headers: dict, ip: str) -> list[str]:
    found: list[str] = []
    for match in URL_HOST_RE.finditer(body or ""):
        host = match.group(1).lower().strip(".")
        if host and host != ip and host not in IGNORED_HOSTS and host not in found:
            found.append(host)
    for match in PROTO_REL_HOST_RE.finditer(body or ""):
        host = match.group(1).lower().strip(".")
        if host and host != ip and host not in IGNORED_HOSTS and host not in found:
            found.append(host)
    location = _header(headers, "Location")
    if location:
        m = URL_HOST_RE.search(location)
        if m:
            host = m.group(1).lower().strip(".")
            if host and host != ip and host not in IGNORED_HOSTS and host not in found:
                found.append(host)
    return found[:15]


def _redirect_host(headers: dict, ip: str) -> str | None:
    location = _header(headers, "Location")
    if not location:
        return None
    m = URL_HOST_RE.search(location)
    if not m:
        return None
    host = m.group(1).lower().strip(".")
    if not host or host == ip or host in IGNORED_HOSTS:
        return None
    return host


def _body_hash(body: str) -> str:
    normalized = re.sub(r"\s+", " ", body or "").strip()
    return hashlib.sha1(normalized.encode("utf-8", "replace")).hexdigest()[:16]


def _sig(status: int | None, headers: dict, body: str) -> dict:
    return {
        "status": status,
        "length": len(body or ""),
        "title": _extract_title(body),
        "hash": _body_hash(body),
        "location": _header(headers, "Location"),
    }


def _sig_equal(a: dict | None, b: dict | None, length_tolerance: int = 32) -> bool:
    if not a or not b:
        return False
    if a["status"] != b["status"]:
        return False
    if a["hash"] == b["hash"]:
        return True
    if a["title"] != b["title"]:
        return False
    if a["location"] != b["location"]:
        return False
    return abs(a["length"] - b["length"]) <= length_tolerance


def _detect_wildcard(base_url: str, host_header: str | None) -> dict | None:
    """Pide 2-3 rutas aleatorias para detectar respuestas comodín (soft 404)."""
    sigs = []
    for _ in range(3):
        path = "hoprecon-" + uuid.uuid4().hex[:12]
        status, headers, body, err = _http_get(
            base_url.rstrip("/") + "/" + path,
            headers=_host_headers(host_header),
            timeout=8,
            limit=50000,
        )
        if err is None and status:
            sigs.append(_sig(status, headers, body))
    if not sigs:
        return None
    first = sigs[0]
    if any(s["status"] != first["status"] for s in sigs):
        return None
    if first["status"] == 404:
        return None
    lengths = sorted(s["length"] for s in sigs)
    median = lengths[len(lengths) // 2]
    close = all(abs(s["length"] - median) <= 16 for s in sigs)
    same_body = len({s["hash"] for s in sigs}) == 1
    same_location = all(s["location"] == first["location"] for s in sigs)
    # Un 200 que devuelve siempre lo mismo (o casi) es un wildcard claro.
    if first["status"] == 200 and (close or same_body):
        return {**first, "length": median}
    # 301/302/403 con la misma firma también son wildcard.
    if first["status"] in REDIRECT_STATUSES and same_location and first["location"]:
        return {**first, "length": median}
    if first["status"] in (401, 403) and close:
        return {**first, "length": median}
    return None


# ---------------------------------------------------------------------------
# Parsing de salidas de herramientas de directorios
# ---------------------------------------------------------------------------

def _normalize_hit(path: str, status, size, url: str = "", location: str = "") -> dict:
    path = (path or "").strip()
    if path.startswith(("http://", "https://")):
        url = path
        path = urlparse(path).path or "/"
    if not path.startswith("/"):
        path = "/" + path.lstrip("/")
    try:
        status_int = int(status) if status not in (None, "") else None
    except (TypeError, ValueError):
        status_int = None
    try:
        size_int = int(size) if size not in (None, "") else None
    except (TypeError, ValueError):
        size_int = None
    return {
        "path": path,
        "status": status_int,
        "size": size_int,
        "url": url,
        "location": (location or "").strip(),
    }


def _parse_dir_hits(tool: str, output: str) -> list[dict]:
    text = _clean(output)
    hits: list[dict] = []

    if tool == "gobuster":
        for line in text.splitlines():
            m = re.search(
                r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d{3})\)"
                r"(?:\s+\[Size:\s*(?P<size>\d+)\])?"
                r"(?:\s+\[-->\s*(?P<location>[^\]]+)\])?",
                line.strip(),
            )
            if m:
                hits.append(_normalize_hit(
                    m.group("path"), m.group("status"), m.group("size"),
                    location=m.groupdict().get("location") or "",
                ))

    elif tool == "feroxbuster":
        for line in text.splitlines():
            m = re.search(
                r"^(?P<status>\d{3})\s+\S+\s+.*?(?P<size>\d+)c\s+(?P<url>https?://\S+)"
                r"(?:\s+->\s+(?P<location>\S+))?",
                line.strip(),
            )
            if m:
                hits.append(_normalize_hit(
                    m.group("url"), m.group("status"), m.group("size"),
                    m.group("url"), location=m.groupdict().get("location") or "",
                ))

    elif tool == "ffuf":
        for line in text.splitlines():
            line = line.strip()
            m = re.search(
                r"^(?P<path>\S+)\s+\[Status:\s*(?P<status>\d{3}),\s*Size:\s*(?P<size>\d+)",
                line,
            )
            if m:
                hits.append(_normalize_hit(m.group("path"), m.group("status"), m.group("size")))
                continue
            # ffuf -s imprime solo URLs
            m2 = re.match(r"^(?P<url>https?://\S+)$", line)
            if m2:
                hits.append(_normalize_hit(m2.group("url"), None, None, m2.group("url")))

    elif tool == "wfuzz":
        for line in text.splitlines():
            m = re.search(
                r"^\s*\d+:\s+(?:C=)?(?P<status>\d{3})\s+.*?"
                r"(?P<size>\d+)\s+Ch\s+[\"'](?P<path>[^\"']*)[\"']",
                line,
            )
            if m:
                hits.append(_normalize_hit(m.group("path"), m.group("status"), m.group("size")))

    elif tool == "dirb":
        for line in text.splitlines():
            m = re.search(
                r"\+\s+(?P<url>https?://\S+)\s+\(CODE:(?P<status>\d{3})\|SIZE:(?P<size>\d+)\)",
                line,
            )
            if m:
                hits.append(_normalize_hit(m.group("url"), m.group("status"), m.group("size"), m.group("url")))

    elif tool == "dirsearch":
        for line in text.splitlines():
            line = line.strip()
            m = re.search(
                r"\[Status:\s*(?P<status>\d{3}),\s*Size:\s*(?P<size>\d+)\]\s+"
                r"(?P<url>https?://\S+)",
                line,
            )
            if m:
                hits.append(_normalize_hit(m.group("url"), m.group("status"), m.group("size"), m.group("url")))
                continue
            m2 = re.match(
                r"^(?P<status>\d{3})\s+-\s+(?P<size>\d+)B\s+-\s+(?P<path>\S+)",
                line,
            )
            if m2:
                hits.append(_normalize_hit(m2.group("path"), m2.group("status"), m2.group("size")))

    else:
        for line in text.splitlines():
            m = re.search(r"\b(200|204|301|302|307|401|403|405|500)\b", line)
            if m and ("http://" in line or line.strip().startswith("/")):
                hits.append(_normalize_hit(line.strip(), m.group(1), None))

    # Deduplicar por path, conservando el primero.
    deduped: list[dict] = []
    seen = set()
    for h in hits:
        if h["path"] in seen:
            continue
        seen.add(h["path"])
        deduped.append(h)
    return deduped


REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def _filter_hits(hits: list[dict], wildcard: dict | None) -> list[dict]:
    if not wildcard:
        return [h for h in hits if h["status"] not in (404, 429)]
    out = []
    for h in hits:
        if h["status"] in (404, 429):
            continue
        if h["status"] == wildcard["status"]:
            if wildcard["status"] in REDIRECT_STATUSES:
                # En redirecciones el tamaño suele ser 0 para todo; solo
                # filtramos si el Location coincide con el del wildcard.
                wl = wildcard.get("location", "")
                hl = h.get("location", "")
                if wl and hl and hl == wl:
                    continue
            elif h["size"] is not None and abs(h["size"] - wildcard["length"]) <= 8:
                continue
        out.append(h)
    return out


def _web_path_for(base_url: str, path: str) -> str:
    """Devuelve la ruta absoluta en el sitio para un hit relativo a base_url."""
    base_path = urlparse(base_url).path or "/"
    path = (path or "").strip()
    if not path.startswith("/"):
        path = "/" + path.lstrip("/")
    if base_path in ("", "/"):
        return path
    prefix = base_path.rstrip("/") + "/"
    if path == base_path.rstrip("/") or path.startswith(prefix):
        return path
    return prefix + path.lstrip("/")


def _url_for_path(base_url: str, path: str) -> str:
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return origin + _web_path_for(base_url, path)


def _absolutize_hits(hits: list[dict], base_url: str) -> list[dict]:
    for hit in hits:
        hit["path"] = _web_path_for(base_url, hit.get("path") or "/")
    return hits


def _verify_hits_against_wildcard(
    base_url: str,
    host_header: str | None,
    hits: list[dict],
    wildcard: dict | None,
) -> list[dict]:
    """Confirma los hits dudosos contra la respuesta real del wildcard."""
    if not wildcard:
        return hits
    if wildcard.get("status") != 200 and wildcard.get("status") not in REDIRECT_STATUSES:
        return hits
    if len(hits) > 120:
        return hits
    verified = []
    for h in hits:
        status, headers, body, err = _http_get(
            _url_for_path(base_url, h["path"]),
            headers=_host_headers(host_header),
            timeout=8,
            limit=50000,
        )
        if err is not None:
            verified.append(h)
            continue
        if wildcard["status"] == 200:
            if wildcard.get("hash") and _body_hash(body) == wildcard["hash"]:
                continue
        else:
            location = _header(headers, "Location")
            if status == wildcard["status"] and location == wildcard.get("location", ""):
                continue
        verified.append(h)
    return verified


# ---------------------------------------------------------------------------
# Directorios / ficheros
# ---------------------------------------------------------------------------

def _dir_tool_command(
    tool: str,
    base_url: str,
    wordlist: str,
    is_https: bool,
    host_header: str | None = None,
    wildcard: dict | None = None,
) -> tuple[str, str]:
    q_url = quote(base_url)
    q_wl = quote(wordlist)
    fuzz_url = quote(base_url.rstrip("/") + "/FUZZ")

    host_opt = ""
    if host_header:
        header = quote(f"Host: {host_header}")
        if tool == "dirsearch":
            host_opt = f" --header={header}"
        else:
            host_opt = f" -H {header}"

    tls = ""
    if is_https:
        if tool == "wfuzz":
            tls = " --ss"
        elif tool == "dirsearch":
            tls = " --skip-tls-verification"
        elif tool in ("gobuster", "feroxbuster", "ffuf", "dirb"):
            tls = " -k"

    wl_size = wildcard.get("length") if wildcard else None
    threads = _threads()
    delay_opt = _delay_opt(tool)

    if tool == "gobuster":
        cmd = f"gobuster dir -u {q_url} -w {q_wl} -t {threads} -q -b 404,429{host_opt}{tls}{delay_opt}"
        if wl_size is not None:
            cmd += f" --exclude-length {wl_size}"
        if wildcard:
            cmd += " --wildcard"
        return cmd, tool
    if tool == "feroxbuster":
        cmd = (
            f"feroxbuster -u {q_url} -w {q_wl} -q --no-state -t {threads} "
            f"--filter-status 404,429{host_opt}{tls}{delay_opt}"
        )
        if wl_size is not None:
            cmd += f" --filter-size {wl_size}"
        return cmd, tool
    if tool == "ffuf":
        cmd = (
            f"ffuf -u {fuzz_url} -w {q_wl} "
            f"-mc 200,204,301,302,307,401,403,405,500 -ac -t {threads} -timeout 10"
            f"{host_opt}{tls}{delay_opt}"
        )
        if wl_size is not None:
            cmd += f" -fs {wl_size}"
        return cmd, tool
    if tool == "wfuzz":
        cmd = f"wfuzz -w {q_wl} -o raw --hc 404,429 -t {threads} -u {fuzz_url}{host_opt}{tls}{delay_opt}"
        if wl_size is not None:
            cmd += f" --hh {wl_size}"
        return cmd, tool
    if tool == "dirb":
        cmd = f"dirb {q_url} {q_wl} -S -r -N 404{host_opt}{tls}{delay_opt}"
        return cmd, tool
    cmd = (
        f"dirsearch -u {q_url} -w {q_wl} --format=plain -q "
        f"--exclude-status=404,429 --threads={threads}{host_opt}{tls}{delay_opt}"
    )
    return cmd, tool


def _add_web_path(s: dict, port: int, host: str, hit: dict) -> None:
    s.setdefault("web_paths", [])
    for existing in s["web_paths"]:
        if (
            existing.get("port") == port
            and existing.get("host") == host
            and existing.get("path") == hit["path"]
        ):
            return
    s["web_paths"].append(
        {
            "port": port,
            "host": host,
            "path": hit["path"],
            "status": hit["status"],
            "size": hit["size"],
        }
    )


def _fallback_path_probe(
    ip: str,
    port: int,
    base_url: str,
    label: str,
    s: dict,
    host_header: str | None = None,
    wildcard: dict | None = None,
    raw_suffix: str = "",
    wordlist_override: str | None = None,
) -> list[dict]:
    """Sondeo HTTP en Python puro por si no hay herramientas de directorios."""
    paths = list(FALLBACK_PATHS)
    wordlist = wordlist_override or _resolve_wordlist()
    for p in _read_wordlist(wordlist, limit=_env_int("HOPRECON_FALLBACK_PATHS", 2000)):
        if p not in paths:
            paths.append(p)

    if wildcard is None:
        wildcard = _detect_wildcard(base_url, host_header)

    delay = _delay_seconds()

    def probe(path: str):
        if delay:
            time.sleep(delay)
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        status, _headers, body, err = _http_get(
            url, headers=_host_headers(host_header), timeout=8, limit=30000
        )
        if err is not None or not status or status in (404, 429):
            return None
        if wildcard and status == wildcard["status"]:
            if wildcard.get("status") in REDIRECT_STATUSES:
                if _header(_headers, "Location") == wildcard.get("location", ""):
                    return None
            else:
                if abs(len(body) - wildcard["length"]) <= 8:
                    return None
                if wildcard.get("status") == 200 and _body_hash(body) == wildcard.get("hash"):
                    return None
        return {
            "path": _web_path_for(base_url, path),
            "status": status,
            "size": len(body),
            "url": url,
            "location": _header(_headers, "Location"),
        }

    hits = []
    with ThreadPoolExecutor(max_workers=_threads()) as pool:
        futures = [pool.submit(probe, p) for p in paths]
        for fut in as_completed(futures):
            item = fut.result()
            if item:
                hits.append(item)
    hits.sort(key=lambda h: (h["status"], h["path"]))
    raw = "\n".join(
        f"{h['path']}  [{h['status']}]  {h['size']} bytes" for h in hits
    ) or "(sin rutas encontradas en el sondeo fallback)"
    st.save_raw(ip, f"paths_fallback_{port}{raw_suffix}.txt", raw)
    st.log_command(s, label, f"python3 urllib path probe ({len(paths)} rutas)", 0)
    host = host_header or ip
    for h in hits:
        _add_web_path(s, port, host, h)
    if hits:
        st.add_finding(
            s, label,
            f"Descubiertas {len(hits)} rutas/ficheros en {base_url} (sondeo Python fallback)",
            detail="\n".join(f"{h['path']} [{h['status']}] {h['size']}b" for h in hits[:60]),
        )
    else:
        st.add_finding(
            s, label,
            f"Sondeo Python de {len(paths)} rutas en {base_url}: sin resultados distintos de 404/wildcard",
        )
    return hits


_RAW_NOISE_PATTERNS = {
    "gobuster": re.compile(r"\(Status:\s*(?:404|429)\)"),
    "feroxbuster": re.compile(r"^(?:404|429)\s+"),
    "ffuf": re.compile(r"\[Status:\s*(?:404|429),"),
    "wfuzz": re.compile(r"^\s*\d+:\s+(?:C=)?(?:404|429)\b"),
    "dirb": re.compile(r"\(CODE:(?:404|429)\|"),
    "dirsearch": re.compile(r"(?:\[Status:\s*(?:404|429),|^(?:404|429)\s+-)"),
}


def _filter_dir_raw(tool: str, text: str) -> str:
    """Limpia la salida de la herramienta y elimina ruido 404/429 antes de guardarla."""
    clean = _clean(text)
    noise = _RAW_NOISE_PATTERNS.get(tool)
    lines: list[str] = []
    for line in clean.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if noise and noise.search(stripped):
            continue
        # Líneas de control/progreso que quedan tras limpiar ANSI.
        if stripped in ("[0K", "[1A", "[0K[1A"):
            continue
        lines.append(line.rstrip())
    max_lines = _env_int("HOPRECON_RAW_MAX_LINES", 4000)
    original = len(lines)
    if original > max_lines:
        lines = lines[:max_lines]
        lines.append(f"... [salida truncada: {original} líneas originales]")
    return "\n".join(lines) + ("\n" if lines else "")


def _enum_directories(
    ip: str,
    port: int,
    base_url: str,
    label: str,
    s: dict,
    is_https: bool,
    host_header: str | None = None,
    timeout: int | None = None,
    wordlist_override: str | None = None,
    raw_suffix: str = "",
) -> list[dict]:
    wordlist = wordlist_override or _resolve_wordlist()
    tool, tool_warning = _resolve_dir_tool()
    if tool_warning:
        st.add_finding(s, label, tool_warning, severity="low")

    wildcard = _detect_wildcard(base_url, host_header)
    if wildcard:
        st.add_finding(
            s, label,
            f"Wildcard/soft-404 detectado en {base_url} "
            f"(HTTP {wildcard['status']}, {wildcard['length']} bytes); se filtra",
            severity="low",
        )

    if tool is None:
        st.add_finding(
            s, label,
            "No hay gobuster/feroxbuster/ffuf/wfuzz/dirb/dirsearch instalados; "
            "se usa sondeo HTTP en Python con lista de rutas comunes",
            severity="low",
        )
        return _fallback_path_probe(
            ip, port, base_url, label, s, host_header, wildcard,
            raw_suffix=raw_suffix, wordlist_override=wordlist_override,
        )

    if not wordlist:
        st.add_finding(
            s, label,
            f"'{tool}' disponible pero no se encontró wordlist (define HOPRECON_WORDLIST); "
            "se usa sondeo HTTP en Python con lista de rutas comunes",
            severity="low",
        )
        return _fallback_path_probe(
            ip, port, base_url, label, s, host_header, wildcard,
            raw_suffix=raw_suffix, wordlist_override=wordlist_override,
        )

    tool_wl = _tool_wordlist(wordlist)
    cmd, parser_key = _dir_tool_command(tool, base_url, tool_wl, is_https, host_header, wildcard)
    extra = f" [Host: {host_header}]" if host_header else ""
    print(f"[enum] {tool} ({wordlist}){extra}...")
    if timeout is None:
        timeout = _env_int("HOPRECON_DIR_TIMEOUT", 600)
    res = run_command(cmd, timeout=timeout)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    raw_filtered = _filter_dir_raw(tool, combined)
    st.save_raw(
        ip,
        f"{tool}_{port}{'_' + host_header if host_header else ''}{raw_suffix}.txt",
        raw_filtered,
    )
    st.log_command(s, label, cmd, res.returncode)

    hits = _filter_hits(_parse_dir_hits(parser_key, combined), wildcard)
    hits = _absolutize_hits(hits, base_url)
    hits = _verify_hits_against_wildcard(base_url, host_header, hits, wildcard)

    if res.returncode != 0 and not hits:
        detail = (res.stderr or res.stdout).strip()[:500]
        st.add_finding(
            s, label,
            f"'{tool}' falló (rc={res.returncode}) en {base_url}; "
            "se ejecuta sondeo HTTP en Python como respaldo",
            detail=detail,
            severity="low",
        )
        return _fallback_path_probe(
            ip, port, base_url, label, s, host_header, wildcard,
            raw_suffix=raw_suffix, wordlist_override=wordlist_override,
        )

    host = host_header or ip
    for h in hits:
        _add_web_path(s, port, host, h)

    if hits:
        st.add_finding(
            s, label,
            f"{tool} {base_url}{extra}: {len(hits)} rutas encontradas",
            detail="\n".join(
                f"{h['path']} [{h['status']}] {h['size']}b" if h["size"] is not None else h["path"]
                for h in hits[:80]
            ),
        )
    else:
        st.add_finding(
            s, label,
            f"{tool} {base_url}{extra}: sin rutas encontradas",
        )
    return hits


# ---------------------------------------------------------------------------
# Fuzzing recursivo de directorios interesantes
# ---------------------------------------------------------------------------

def _interesting_dirs(hits: list[dict]) -> list[str]:
    dirs: list[str] = []
    for hit in hits:
        if hit.get("status") not in RECURSE_STATUSES:
            continue
        path = (hit.get("path") or "").strip()
        if not path.startswith("/") or path == "/":
            continue
        base = path.rstrip("/")
        last = base.rsplit("/", 1)[-1].lower()
        if not last or last in RECURSE_SKIP_DIRS:
            continue
        # Los ficheros (con extensión) no se fuzzean como directorios.
        if "." in last:
            continue
        full = base + "/"
        if full not in dirs:
            dirs.append(full)
    return dirs


def _recurse_directories(
    ip: str,
    port: int,
    base_url: str,
    label: str,
    s: dict,
    is_https: bool,
    host_header: str | None,
    hits: list[dict],
    depth: int = 0,
    seen: set[str] | None = None,
) -> None:
    if _env_int("HOPRECON_RECURSE", 1) <= 0:
        return
    max_depth = _env_int("HOPRECON_RECURSE_DEPTH", 1)
    if depth >= max_depth:
        return
    seen = seen or set()
    max_dirs = _env_int("HOPRECON_RECURSE_MAX", 4)
    dirs: list[tuple[str, str]] = []
    for path in _interesting_dirs(hits):
        target = base_url.rstrip("/") + path
        if target in seen:
            continue
        dirs.append((path, target))
        if len(dirs) >= max_dirs:
            break
    if not dirs:
        return

    recurse_wl = os.environ.get("HOPRECON_RECURSE_WORDLIST", "").strip()
    if recurse_wl:
        recurse_wl = os.path.expanduser(recurse_wl)
        if not os.path.isfile(recurse_wl):
            st.add_finding(
                s, label,
                f"Wordlist recursiva no encontrada: {recurse_wl}; se usa la principal recortada",
                severity="low",
            )
            recurse_wl = ""
    if not recurse_wl:
        main_wl = _resolve_wordlist()
        if not main_wl:
            return
        recurse_wl = _extension_wordlist(
            main_wl,
            _env_int("HOPRECON_RECURSE_LIMIT", 1000),
            _extensions(),
        )

    st.add_finding(
        s, label,
        f"Fuzzing recursivo en {len(dirs)} directorio(s): "
        + ", ".join(path for path, _target in dirs),
        detail="Se usa una wordlist reducida para no multiplicar peticiones.",
    )
    for path, target in dirs:
        seen.add(target)
        suffix = "_" + re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_")
        print(f"[enum] recursivo {target}...")
        sub_hits = _enum_directories(
            ip, port, target, label, s,
            is_https=is_https,
            host_header=host_header,
            timeout=_env_int("HOPRECON_RECURSE_TIMEOUT", 240),
            wordlist_override=recurse_wl,
            raw_suffix=suffix,
        )
        if depth + 1 < max_depth and sub_hits:
            _recurse_directories(
                ip, port, target, label, s, is_https, host_header,
                sub_hits, depth=depth + 1, seen=seen,
            )


# ---------------------------------------------------------------------------
# Vhosts / subdominios
# ---------------------------------------------------------------------------

def _domains_from(hostnames: list[str], ip: str) -> list[str]:
    domains: list[str] = []
    env = os.environ.get("HOPRECON_DOMAIN", "").strip().strip(".")
    if env:
        domains.append(env)
    for h in hostnames:
        h = (h or "").lower().strip(".")
        if not h or _is_ip(h) or h in COMMON_DOMAINS:
            continue
        if h not in domains:
            domains.append(h)
        parts = h.split(".")
        if len(parts) > 2:
            parent = ".".join(parts[-2:])
            if parent not in domains:
                domains.append(parent)
    return domains


def _add_vhost(s: dict, entry: dict) -> None:
    s.setdefault("vhosts", [])
    for existing in s["vhosts"]:
        if existing.get("port") == entry.get("port") and existing.get("host") == entry.get("host"):
            return
    s["vhosts"].append(entry)


def _probe_vhost(base_url: str, name: str) -> dict | None:
    status, headers, body, err = _http_get(
        base_url, headers=_host_headers(name), timeout=8, limit=50000
    )
    if err is not None or not status:
        return None
    return _sig(status, headers, body)


def _enum_vhosts(
    ip: str,
    port: int,
    base_url: str,
    label: str,
    s: dict,
    baseline: dict | None,
    hostnames: list[str],
    is_https: bool,
) -> list[str]:
    if baseline is None:
        return []

    candidates: list[str] = []
    domains = _domains_from(hostnames, ip)

    # 0) El dominio base (por ejemplo HOPRECON_DOMAIN=target.htb) también
    #    puede ser el vhost real, así que se prueba tal cual.
    for d in domains:
        if d not in candidates:
            candidates.append(d)

    # 1) Hostnames vistos en el HTML/cabeceras (suelen ser el dominio real).
    for h in hostnames:
        if "." in h and h not in COMMON_DOMAINS and h not in candidates:
            candidates.append(h)

    # 2) Nombres típicos.
    candidates.extend(VHOST_NAMES)

    # 3) Wordlist de subdominios, si existe.
    vhost_wl = _resolve_vhost_wordlist()
    limit = _env_int("HOPRECON_VHOST_LIMIT", 2000)
    for name in _read_wordlist(vhost_wl, limit=limit):
        name = name.strip().strip(".")
        if not name or " " in name or "/" in name:
            continue
        candidates.append(name)

    # 4) nombre.dominio para los dominios detectados.
    for n in VHOST_NAMES:
        for d in domains[:3]:
            candidates.append(f"{n}.{d}")

    # Deduplicar / limpiar.
    cleaned: list[str] = []
    seen = set()
    for name in candidates:
        name = (name or "").strip().strip(".").lower()
        if not name or name == ip or name in seen:
            continue
        if len(name) > 253:
            continue
        seen.add(name)
        cleaned.append(name)

    # 5) Vhosts aleatorios: sirven para detectar el "vhost por defecto" y no
    # marcar como hallazgo cualquier nombre que devuelva la misma página.
    negatives: list[dict] = []
    for _ in range(2):
        random_name = f"hoprecon-{uuid.uuid4().hex[:12]}"
        sig = _probe_vhost(base_url, random_name)
        if sig:
            negatives.append(sig)

    def probe(name: str):
        sig = _probe_vhost(base_url, name)
        if not sig:
            return None
        # Un Host con sintaxis inválida suele devolver 400 (p.ej. "1" o
        # "gc._msdcs"). No es un vhost, es el servidor rechazando la cabecera.
        if sig["status"] in (400, 414, 431):
            return None
        if _sig_equal(sig, baseline):
            return None
        for neg in negatives:
            if _sig_equal(sig, neg):
                return None
        return {"host": name, **sig}

    found: list[dict] = []
    workers = min(_threads(), max(8, len(cleaned)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe, name) for name in cleaned]
        for fut in as_completed(futures):
            item = fut.result()
            if item:
                found.append(item)
    found.sort(key=lambda h: h["host"])

    raw_lines = [
        f"Host: {h['host']} -> HTTP {h['status']} ({h['length']}b) {h['title']}"
        for h in found
    ]
    st.save_raw(
        ip,
        f"vhosts_{port}.txt",
        f"Probados {len(cleaned)} nombres contra {base_url}\n"
        + (f"Vhosts por defecto (aleatorios): {len(negatives)}\n" if negatives else "")
        + ("\n".join(raw_lines) or "(sin vhosts distintos)"),
    )
    st.log_command(s, label, f"python3 urllib vhost/Host scan ({len(cleaned)} nombres)", 0)

    for h in found:
        _add_vhost(
            s,
            {
                "port": port,
                "host": h["host"],
                "status": h["status"],
                "length": h["length"],
                "title": h["title"],
                "source": "vhost",
            },
        )

    if found:
        st.add_finding(
            s, label,
            f"Vhosts/subdominios por Host header en {base_url} ({len(found)}): "
            f"{', '.join(h['host'] for h in found[:15])}",
            detail="\n".join(raw_lines[:60]),
        )
    else:
        st.add_finding(
            s, label,
            f"Vhost scan en {base_url}: {len(cleaned)} nombres probados sin "
            "diferencias con la respuesta base ni con vhosts aleatorios",
        )

    return [h["host"] for h in found]


def _dns_subdomains(domains: list[str], ip: str, s: dict, label: str) -> list[str]:
    if not domains:
        return []
    if os.environ.get("HOPRECON_DNS", "1").strip() == "0":
        return []

    names = _read_wordlist(_resolve_vhost_wordlist(), limit=_env_int("HOPRECON_DNS_LIMIT", 300))
    if not names:
        names = VHOST_NAMES

    targets: list[str] = []
    resolved: list[tuple[str, str]] = []
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(3)
    try:
        # Wildcard DNS: si cualquier subdominio aleatorio resuelve, el brute
        # force por DNS no aporta nada.
        wildcard_ips: set[str] = set()
        for _ in range(2):
            try:
                wildcard_ips.add(
                    socket.gethostbyname(f"hoprecon-{uuid.uuid4().hex[:12]}.{domains[0]}")
                )
            except OSError:
                pass
        if wildcard_ips:
            st.add_finding(
                s, label,
                f"DNS wildcard detectado para {domains[0]} "
                f"(resuelve a {', '.join(sorted(wildcard_ips))}); "
                "se omite el brute force DNS",
                severity="low",
            )
            return []

        def resolve(fqdn: str):
            try:
                return fqdn, socket.gethostbyname(fqdn)
            except OSError:
                return fqdn, None

        targets = [f"{name}.{domain}" for domain in domains[:3] for name in names]
        with ThreadPoolExecutor(max_workers=_threads()) as pool:
            futures = [pool.submit(resolve, fqdn) for fqdn in targets]
            for fut in as_completed(futures):
                fqdn, res_ip = fut.result()
                if res_ip and res_ip not in wildcard_ips:
                    resolved.append((fqdn, res_ip))
    finally:
        socket.setdefaulttimeout(old_timeout)

    resolved.sort()
    st.save_raw(
        ip,
        "dns_subdomains.txt",
        "\n".join(f"{fqdn} -> {res_ip}" for fqdn, res_ip in resolved)
        or "(sin subdominios DNS resueltos)",
    )
    st.log_command(s, label, f"python3 socket DNS brute ({len(targets)} nombres)", 0)

    try:
        target_ip = socket.gethostbyname(ip)
    except OSError:
        target_ip = ip

    for fqdn, res_ip in resolved:
        _add_vhost(
            s,
            {
                "port": 0,
                "host": fqdn,
                "status": None,
                "length": None,
                "title": f"DNS -> {res_ip}",
                "source": "dns",
            },
        )

    if resolved:
        st.add_finding(
            s, label,
            f"Subdominios DNS resueltos ({len(resolved)}): "
            f"{', '.join(fqdn for fqdn, _ in resolved[:20])}",
            detail="\n".join(f"{fqdn} -> {res_ip}" for fqdn, res_ip in resolved[:60]),
        )
    else:
        st.add_finding(
            s, label,
            f"DNS: {len(targets)} subdominios probados para "
            f"{', '.join(domains[:3])} sin resoluciones nuevas",
        )

    # Solo fuzzeamos por la IP objetivo los subdominios que apuntan a ella;
    # los que resuelven a otra IP quedan registrados pero no se escanean.
    return [fqdn for fqdn, res_ip in resolved if res_ip == target_ip]


def _fuzz_vhosts(
    ip: str,
    port: int,
    base_url: str,
    label: str,
    s: dict,
    is_https: bool,
    vhosts: list[str],
    primary_host: str | None,
) -> None:
    max_fuzz = _env_int("HOPRECON_MAX_VHOST_FUZZ", 2)
    timeout = _env_int("HOPRECON_VHOST_FUZZ_TIMEOUT", 300)
    done = 0
    for host in vhosts:
        if done >= max_fuzz:
            break
        if not host or host == primary_host:
            continue
        entry = next(
            (
                v for v in s.get("vhosts", [])
                if v.get("port") == port and v.get("host") == host
            ),
            None,
        )
        if entry and entry.get("status") in (400, 414, 431):
            continue
        print(f"[enum] fuzzing vhost {host}...")
        vhost_hits = _enum_directories(
            ip, port, base_url, f"{label}:vhost={host}", s, is_https,
            host_header=host, timeout=timeout,
        )
        _recurse_directories(
            ip, port, base_url, f"{label}:vhost={host}", s, is_https,
            host_header=host, hits=vhost_hits,
        )
        done += 1


# ---------------------------------------------------------------------------
# HTTP/HTTPS
# ---------------------------------------------------------------------------

def enum_http(ip: str, port: int, s: dict, https: bool = False) -> None:
    scheme = "https" if https else "http"
    base_url = f"{scheme}://{ip}:{port}"
    label = f"enum_{'https' if https else 'http'}:{port}"

    s.setdefault("vhosts", [])
    s.setdefault("web_paths", [])

    # 1) Primera petición sin seguir redirecciones: así vemos si la IP
    #    redirige a un dominio/vhost (muy típico en HTB).
    status0, headers0, body0, err0 = _http_get(
        base_url, timeout=15, follow_redirects=False
    )
    redirect_host = _redirect_host(headers0, ip)
    primary_host = redirect_host

    # 2) Home real, siguiendo redirecciones contra la IP y con Host correcto.
    status, headers, body, err = _fetch_web(base_url, primary_host, timeout=15)

    header_txt = "\n".join(f"{k}: {v}" for k, v in headers.items())
    st.save_raw(
        ip,
        f"http_home_{port}.txt",
        f"URL: {base_url}\n"
        f"HOST HEADER: {primary_host or '(ninguno)'}\n"
        f"REDIRECT HOST: {redirect_host or '(ninguno)'}\n"
        f"ERROR: {err or ''}\nSTATUS: {status}\n\n"
        f"HEADERS:\n{header_txt}\n\nBODY:\n{body[:150000]}",
    )
    st.log_command(s, label, f"GET {base_url} (urllib, Host={primary_host or '-'})", 0 if err is None else 1)

    baseline = None
    hostnames: list[str] = []
    if err is not None:
        st.add_finding(
            s, label,
            f"No se pudo obtener {base_url}: {err}",
            severity="medium",
        )
    else:
        baseline = _sig(status, headers, body)
        title = _extract_title(body)
        server = _header(headers, "Server")
        hostnames = _extract_hostnames(body, headers, ip)
        if redirect_host and redirect_host not in hostnames:
            hostnames.insert(0, redirect_host)

        summary = f"HTTP {base_url} -> {status}"
        if primary_host:
            summary += f" | Host: {primary_host}"
        if title:
            summary += f" | título: {title}"
        if server:
            summary += f" | server: {server}"
        summary += f" | {len(body)} bytes"
        detail_parts = []
        if redirect_host:
            detail_parts.append(
                f"La IP redirige a '{redirect_host}'. Se reutiliza como Host header "
                "para enumerar el sitio real."
            )
        location = _header(headers, "Location")
        if location:
            detail_parts.append(f"Location: {location}")
        if hostnames:
            detail_parts.append("Hostnames/enlaces detectados: " + ", ".join(hostnames))
        st.add_finding(s, label, summary, detail="\n".join(detail_parts))

        if redirect_host:
            _add_vhost(
                s,
                {
                    "port": port,
                    "host": redirect_host,
                    "status": status,
                    "length": len(body),
                    "title": title,
                    "source": "redirect",
                },
            )

    # 3) whatweb y nikto si existen.
    if tool_available("whatweb"):
        whatweb = f"whatweb {quote(base_url)}"
        res = run_command(whatweb, timeout=60)
        st.save_raw(ip, f"whatweb_{port}.txt", res.stdout + res.stderr)
        st.log_command(s, label, whatweb, res.returncode)
        if res.stdout.strip():
            st.add_finding(s, label, f"whatweb {base_url}: {res.stdout.strip().splitlines()[0][:300]}")
        elif res.stderr.strip():
            st.add_finding(s, label, f"whatweb {base_url}: {res.stderr.strip()[:300]}")
    else:
        _note_missing(s, label, "whatweb", "la identificación de tecnologías web")

    if tool_available("nikto"):
        vhost_opt = f" -vhost {quote(primary_host)}" if primary_host else ""
        nikto = f"nikto -h {quote(base_url)} -maxtime 180{vhost_opt}"
        res = run_command(nikto, timeout=220)
        st.save_raw(ip, f"nikto_{port}.txt", res.stdout + res.stderr)
        st.log_command(s, label, nikto, res.returncode)
        if res.stdout.strip():
            st.add_finding(s, label, f"nikto {base_url}: revisa raw/nikto_{port}.txt")
    else:
        _note_missing(s, label, "nikto", "el escaneo de vulnerabilidades web básicas")

    # 4) Directorios/ficheros del sitio principal (con Host correcto).
    main_hits = _enum_directories(
        ip, port, base_url, label, s, is_https=https, host_header=primary_host
    )

    # 4b) Pasada de extensiones sobre el sitio principal: la wordlist normal
    # suele tener nombres sin extensión ("panel", "index") y el servidor
    # responde 404 a /panel/index; con /panel/index.php sí aparece. Se hace
    # con una lista corta para no multiplicar el escaneo principal.
    main_wl = _resolve_wordlist()
    if _env_int("HOPRECON_EXT_PASS", 1) > 0 and _extensions() and main_wl:
        ext_wl = _extension_wordlist(
            main_wl,
            _env_int("HOPRECON_EXT_LIMIT", 1500),
            _extensions(),
        )
        if ext_wl and ext_wl != main_wl:
            print("[enum] pasada de extensiones en el sitio principal...")
            ext_hits = _enum_directories(
                ip, port, base_url, label, s, is_https=https,
                host_header=primary_host,
                timeout=_env_int("HOPRECON_EXT_TIMEOUT", 300),
                wordlist_override=ext_wl,
                raw_suffix="_ext",
            )
            main_hits.extend(ext_hits)

    _recurse_directories(
        ip, port, base_url, label, s, is_https=https,
        host_header=primary_host, hits=main_hits,
    )

    # 5) Vhosts/subdominios por Host header.
    found_vhosts = _enum_vhosts(
        ip, port, base_url, label, s, baseline, hostnames, is_https=https
    )

    # 6) Subdominios por DNS.
    dns_vhosts = _dns_subdomains(_domains_from(hostnames, ip), ip, s, label)

    # 7) Fuzzear los vhosts/subdominios nuevos.
    all_vhosts: list[str] = []
    for host in found_vhosts + dns_vhosts:
        if host and host not in all_vhosts:
            all_vhosts.append(host)
    _fuzz_vhosts(ip, port, base_url, label, s, https, all_vhosts, primary_host)

    st.mark_done(s, label)


# ---------------------------------------------------------------------------
# Active Directory / LDAP / Kerberos / SMB
# ---------------------------------------------------------------------------

def _ad_state(s: dict) -> dict:
    ad = s.setdefault("ad", {})
    defaults = {
        "detected": False,
        "domain": "",
        "netbios_domain": "",
        "forest": "",
        "dc_hostname": "",
        "fqdn": "",
        "base_dn": "",
        "ldap_url": "",
        "ldap_anonymous": False,
        "smb_signing": "",
        "domain_sid": "",
        "users": [],
        "groups": [],
        "computers": [],
        "shares": [],
        "asrep_users": [],
        "sources": [],
        "notes": [],
    }
    for key, value in defaults.items():
        ad.setdefault(key, value)
    return ad


def _cap_text(text: str, max_lines: int = 3000) -> str:
    clean = _clean(text)
    lines = clean.splitlines()
    if len(lines) > max_lines:
        original = len(lines)
        lines = lines[:max_lines] + [f"... [salida truncada: {original} líneas originales]"]
    return "\n".join(lines) + ("\n" if lines else "")


def _add_unique(items: list, values, limit: int = 500) -> list:
    """Añade strings únicos (sin distinguir mayúsculas) y devuelve los nuevos."""
    seen = {str(x).strip().lower() for x in items}
    added = []
    for value in values:
        if value is None:
            continue
        value = str(value).strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        items.append(value)
        seen.add(key)
        added.append(value)
        if len(items) >= limit:
            break
    return added


def _ad_port_info(s: dict) -> tuple[set[int], set[str]]:
    ports: set[int] = set()
    services: set[str] = set()
    for p in s.get("ports", []):
        try:
            ports.add(int(p.get("port", 0)))
        except (TypeError, ValueError):
            pass
        services.add(str(p.get("service", "")).lower())
    return ports, services


def _ad_indicators(s: dict) -> bool:
    ports, services = _ad_port_info(s)
    if ports & AD_PORTS or services & AD_SERVICES:
        return True
    ad = s.get("ad", {}) or {}
    domain = str(ad.get("domain", "")).strip()
    if domain and domain.upper() not in NON_AD_DOMAINS:
        return True
    return False


def _ldap_urls(ip: str, ports: set[int], services: set[str]) -> list[str]:
    urls: list[str] = []
    for port, scheme in ((389, "ldap"), (3268, "ldap"), (636, "ldaps"), (3269, "ldaps")):
        if port in ports:
            urls.append(f"{scheme}://{ip}:{port}")
    if not urls and (services & {"ldap", "ldaps", "ldapssl"}):
        urls.append(f"ldap://{ip}:389")
    return urls


def _find_impacket_script(name: str) -> str | None:
    candidates = [
        f"/usr/share/doc/python3-impacket/examples/{name}",
        f"/usr/share/impacket/examples/{name}",
        f"/usr/lib/python3/dist-packages/impacket/examples/{name}",
        f"/opt/impacket/examples/{name}",
    ]
    found = find_first_file(candidates)
    if found:
        return found
    for path in glob.glob(f"/usr/share/doc/*impacket*/examples/{name}"):
        if os.path.exists(path):
            return path
    return None


def _resolve_ad_user_wordlist() -> str | None:
    env = os.environ.get("HOPRECON_AD_USER_WORDLIST", "").strip()
    candidates = ([env] if env else []) + AD_USER_WORDLIST_CANDIDATES
    return find_first_file(candidates)


def _dn_to_domain(dn: str) -> str:
    parts = re.findall(r"(?:^|,)\s*DC=([^,]+)", dn or "", re.I)
    return ".".join(p.strip() for p in parts).lower()


def _domain_to_dn(domain: str) -> str:
    parts = [p for p in (domain or "").strip(".").split(".") if p]
    return ",".join(f"DC={p}" for p in parts)


def _parse_ldif_entries(text: str) -> list[dict[str, list[str]]]:
    """Parser LDIF mínimo (con continuación de líneas y valores base64)."""
    entries: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] = {}
    last_key: str | None = None
    for raw in _clean(text).splitlines():
        line = raw.rstrip()
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            last_key = None
            continue
        if line.startswith("#"):
            continue
        if line.startswith(" ") and last_key:
            vals = current.get(last_key)
            if vals:
                vals[-1] += line[1:]
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        if not key or " " in key:
            continue
        if val.startswith(":"):
            raw_val = val[1:].strip()
            try:
                val = base64.b64decode(raw_val).decode("utf-8", "replace")
            except Exception:
                val = raw_val
        else:
            val = val.strip()
        key_l = key.lower()
        if key_l == "dn":
            if current:
                entries.append(current)
                current = {}
            current.setdefault("dn", []).append(val)
            last_key = "dn"
            continue
        current.setdefault(key_l, []).append(val)
        last_key = key_l
    if current:
        entries.append(current)
    return entries


def _ldif_values(entry: dict, key: str) -> list[str]:
    return [str(v).strip() for v in entry.get(key.lower(), []) if str(v).strip()]


def _ldif_first(entry: dict, *keys: str) -> str:
    for key in keys:
        vals = entry.get(key.lower(), [])
        for val in vals:
            val = str(val).strip()
            if val:
                return val
    return ""


def _parse_nmap_script_fields(text: str, script: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    in_script = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            in_script = False
            continue
        content = stripped[1:]
        if content.startswith("_"):
            content = content[1:]
        content = content.strip()
        if re.match(rf"^{re.escape(script)}:\s*$", content):
            in_script = True
            continue
        if in_script:
            m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", content)
            if m:
                key = m.group(1).lower()
                val = m.group(2).strip()
                if val:
                    fields.setdefault(key, []).append(val)
    return fields


def _ldap_rootdse(ip: str, s: dict, label: str, url: str) -> dict[str, list[str]]:
    port = url.rsplit(":", 1)[-1]
    raw_name = f"ad_ldap_rootdse_{port}.txt"
    if tool_available("ldapsearch"):
        prefix = "LDAPTLS_REQCERT=never " if url.startswith("ldaps://") else ""
        attrs = (
            "defaultNamingContext rootDomainNamingContext namingContexts dnsHostName "
            "forestFunctionality domainFunctionality domainControllerFunctionality "
            "supportedSASLMechanisms ldapServiceName serverName"
        )
        cmd = (
            f"{prefix}ldapsearch -x -H {quote(url)} -s base -b \"\" "
            f"-l 10 {quote('(objectClass=*)')} {attrs}"
        )
        res = run_command(cmd, timeout=20)
        raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
        st.save_raw(ip, raw_name, _cap_text(raw, 1500))
        st.log_command(s, label, cmd, res.returncode)
        entries = _parse_ldif_entries(res.stdout or "")
        for entry in entries:
            if any(
                k in entry
                for k in ("defaultnamingcontext", "rootdomainnamingcontext", "namingcontexts", "dnshostname")
            ):
                return entry
        for entry in entries:
            if any(k not in ("result", "text", "dn") for k in entry):
                return entry
        return {}
    if tool_available("nmap"):
        cmd = f"nmap -Pn -p {port} --script ldap-rootdse {quote(ip)}"
        res = run_command(cmd, timeout=30)
        raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
        st.save_raw(ip, raw_name, _cap_text(raw, 1500))
        st.log_command(s, label, cmd, res.returncode)
        return _parse_nmap_script_fields(raw, "ldap-rootdse")
    return {}


def _ldap_search_entries(
    ip: str,
    s: dict,
    label: str,
    url: str,
    base_dn: str,
    filter_: str,
    attrs: str,
    raw_name: str,
    size_limit: int = 200,
    timeout: int = 25,
) -> tuple[list[dict], object, str]:
    prefix = "LDAPTLS_REQCERT=never " if url.startswith("ldaps://") else ""
    cmd = (
        f"{prefix}ldapsearch -x -H {quote(url)} -b {quote(base_dn)} -s sub "
        f"-z {size_limit} -l 15 {quote(filter_)} {attrs}"
    )
    res = run_command(cmd, timeout=timeout)
    raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
    st.save_raw(ip, raw_name, _cap_text(raw, 3000))
    st.log_command(s, label, cmd, res.returncode)
    entries = [
        e for e in _parse_ldif_entries(res.stdout or "")
        if any(k not in ("result", "text", "dn") for k in e)
    ]
    return entries, res, raw


def _enumerate_ldap(ip: str, s: dict, label: str, url: str, base_dn: str, ad: dict) -> None:
    if not url or not base_dn:
        return
    entries, res, _raw = _ldap_search_entries(
        ip, s, label, url, base_dn,
        "(objectClass=person)",
        "sAMAccountName uid cn displayName mail userAccountControl",
        "ad_ldap_users.txt",
    )
    if res.returncode != 0 and not entries:
        ad["notes"].append("LDAP: búsqueda anónima de usuarios no permitida o fallida")
        return
    users = []
    for entry in entries:
        name = _ldif_first(entry, "sAMAccountName", "uid", "cn")
        if name:
            users.append(name)
    _add_unique(ad["users"], users)

    groups = []
    g_entries, _, _ = _ldap_search_entries(
        ip, s, label, url, base_dn,
        "(objectClass=group)", "cn sAMAccountName",
        "ad_ldap_groups.txt", size_limit=100,
    )
    for entry in g_entries:
        name = _ldif_first(entry, "cn", "sAMAccountName")
        if name:
            groups.append(name)
    _add_unique(ad["groups"], groups)

    computers = []
    c_entries, _, _ = _ldap_search_entries(
        ip, s, label, url, base_dn,
        "(objectClass=computer)", "cn dNSHostName operatingSystem",
        "ad_ldap_computers.txt", size_limit=100,
    )
    for entry in c_entries:
        host = _ldif_first(entry, "dNSHostName", "cn")
        if not host:
            continue
        os_name = _ldif_first(entry, "operatingSystem")
        computers.append(f"{host} ({os_name})" if os_name else host)
    _add_unique(ad["computers"], computers)
    ad["ldap_anonymous"] = True
    ad["notes"].append(
        f"LDAP anónimo: {len(users)} usuarios, {len(groups)} grupos, {len(computers)} equipos"
    )


def _parse_rpcclient(text: str) -> dict:
    info = {"users": [], "groups": [], "domain": "", "sid": "", "os_version": ""}
    for line in _clean(text).splitlines():
        m = re.search(r"user:\[([^\]]+)\]\s+rid:\[", line, re.I)
        if m:
            info["users"].append(m.group(1).strip())
            continue
        m = re.search(r"group:\[([^\]]+)\]\s+rid:\[", line, re.I)
        if m:
            info["groups"].append(m.group(1).strip())
            continue
        m = re.match(r"^\s*Domain Name:\s*(\S+)", line, re.I)
        if m and not info["domain"]:
            info["domain"] = m.group(1).strip()
        m = re.match(r"^\s*Domain Sid:\s*(\S+)", line, re.I)
        if m and not info["sid"]:
            info["sid"] = m.group(1).strip()
        m = re.match(r"^\s*os version\s*:\s*(.+)$", line, re.I)
        if m and not info["os_version"]:
            info["os_version"] = m.group(1).strip()
    return info


def _run_rpcclient(ip: str, s: dict, label: str, ad: dict) -> dict:
    info = {"users": [], "groups": [], "domain": "", "sid": "", "os_version": ""}
    if not tool_available("rpcclient"):
        return info
    commands = "srvinfo; querydominfo; enumdomusers; enumdomgroups; enumdomains"
    cmd = f"rpcclient -U '' -N {quote(ip)} -c {quote(commands)}"
    res = run_command(cmd, timeout=40)
    raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
    st.save_raw(ip, "ad_rpcclient.txt", _cap_text(raw, 2500))
    st.log_command(s, label, cmd, res.returncode)
    info = _parse_rpcclient(raw)
    _add_unique(ad["users"], info["users"])
    _add_unique(ad["groups"], info["groups"])
    if info["domain"] and info["domain"].upper() not in NON_AD_DOMAINS:
        if not ad.get("domain"):
            ad["domain"] = info["domain"]
        if "." not in info["domain"] and not ad.get("netbios_domain"):
            ad["netbios_domain"] = info["domain"].upper()
    if info["sid"] and not ad.get("domain_sid"):
        ad["domain_sid"] = info["sid"]
    if info["os_version"]:
        os_info = s.setdefault("os", {})
        if not os_info.get("name"):
            os_info["name"] = f"Windows (SMB os version {info['os_version']})"
            os_info["source"] = "rpcclient srvinfo"
        details = os_info.setdefault("details", [])
        msg = f"rpcclient srvinfo: os version {info['os_version']}"
        if msg not in details:
            details.append(msg)
    return info


def _parse_lookupsid(text: str) -> dict:
    info = {"users": [], "groups": [], "sid": ""}
    for line in _clean(text).splitlines():
        m = re.search(r"Domain SID is:\s*(\S+)", line)
        if m and not info["sid"]:
            info["sid"] = m.group(1).strip()
        m = re.match(r"^\s*\d+:\s*[^\\]+\\(.+?)\s+\((SidType\w+)\)", line)
        if not m:
            continue
        name, kind = m.group(1).strip(), m.group(2)
        if kind == "SidTypeUser":
            info["users"].append(name)
        elif kind in ("SidTypeGroup", "SidTypeAlias"):
            info["groups"].append(name)
    return info


def _run_lookupsid(ip: str, s: dict, label: str, ad: dict) -> dict:
    info = {"users": [], "groups": [], "sid": ""}
    script = _find_impacket_script("lookupsid.py")
    if not script:
        return info
    max_rid = _env_int("HOPRECON_AD_RID_MAX", 2000)
    cmd = f"python3 {quote(script)} -no-pass {quote(ip)} {max_rid}"
    res = run_command(cmd, timeout=70)
    raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
    st.save_raw(ip, "ad_lookupsid.txt", _cap_text(raw, 2500))
    st.log_command(s, label, cmd, res.returncode)
    info = _parse_lookupsid(raw)
    _add_unique(ad["users"], info["users"])
    _add_unique(ad["groups"], info["groups"])
    if info["sid"] and not ad.get("domain_sid"):
        ad["domain_sid"] = info["sid"]
    return info


def _parse_enum4linux(text: str) -> dict:
    info = {"users": [], "groups": [], "domain": "", "sid": ""}
    for line in _clean(text).splitlines():
        m = re.search(r"user:\[([^\]]+)\]", line, re.I)
        if m:
            info["users"].append(m.group(1).strip())
        m = re.search(r"group:\[([^\]]+)\]", line, re.I)
        if m:
            info["groups"].append(m.group(1).strip())
        m = re.match(r"^\s*Domain Name:\s*(\S+)", line, re.I)
        if m and not info["domain"]:
            info["domain"] = m.group(1).strip()
        m = re.match(r"^\s*Domain Sid:\s*(\S+)", line, re.I)
        if m and not info["sid"]:
            info["sid"] = m.group(1).strip()
    return info


def _parse_smbclient_shares(text: str) -> list[str]:
    shares: list[str] = []
    in_table = False
    for line in _clean(text).splitlines():
        if re.match(r"^\s*Sharename\s+Type\s+Comment", line, re.I):
            in_table = True
            continue
        if not in_table:
            continue
        if not line.strip():
            if shares:
                break
            continue
        if re.match(r"^\s*-+\s+", line):
            continue
        m = re.match(r"^\s*(\S+)\s+(Disk|IPC|Printer)\s*(.*)$", line, re.I)
        if m:
            name, typ, comment = m.group(1), m.group(2), m.group(3).strip()
            entry = f"{name} ({typ})"
            if comment:
                entry += f" - {comment}"
            if entry not in shares:
                shares.append(entry)
        elif shares:
            break
    return shares


def _disk_share_names(text: str, include_admin: bool = False) -> list[str]:
    """Nombres de recursos tipo Disk de `smbclient -L`, sin IPC$/printers.

    Por defecto excluye los shares admin (`C$`, `ADMIN$`...) porque suelen
    ser el disco entero: descargarlos recursivamente no tiene sentido para
    un barrido de credenciales y puede tardar para siempre/llenar el disco.
    """
    names: list[str] = []
    in_table = False
    for line in _clean(text).splitlines():
        if re.match(r"^\s*Sharename\s+Type\s+Comment", line, re.I):
            in_table = True
            continue
        if not in_table:
            continue
        if not line.strip():
            if names:
                break
            continue
        if re.match(r"^\s*-+\s+", line):
            continue
        m = re.match(r"^\s*(\S+)\s+Disk\b", line, re.I)
        if m:
            name = m.group(1)
            if not include_admin and name.endswith("$"):
                continue
            if name not in names:
                names.append(name)
        elif names:
            break
    return names


def _import_smb_raw(ip: str, s: dict, label: str, ad: dict, ports: set[int]) -> None:
    raw_dir = st.target_dir(ip) / "raw"
    for path in sorted(raw_dir.glob("enum4linux*_*.txt")):
        try:
            text = path.read_text(errors="replace")[:600000]
        except OSError:
            continue
        info = _parse_enum4linux(text)
        _add_unique(ad["users"], info["users"])
        _add_unique(ad["groups"], info["groups"])
        if info["domain"] and info["domain"].upper() not in NON_AD_DOMAINS:
            if not ad.get("domain"):
                ad["domain"] = info["domain"]
            if "." not in info["domain"] and not ad.get("netbios_domain"):
                ad["netbios_domain"] = info["domain"].upper()
        if info["sid"] and not ad.get("domain_sid"):
            ad["domain_sid"] = info["sid"]

    smbclient_files = sorted(raw_dir.glob("smbclient_list_*.txt"))
    if not smbclient_files and (445 in ports or 139 in ports) and tool_available("smbclient"):
        port = 445 if 445 in ports else 139
        cmd = f"smbclient -L {quote(ip)} -N -p {port}"
        res = run_command(cmd, timeout=30)
        raw = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
        st.save_raw(ip, f"smbclient_list_{port}.txt", _cap_text(raw, 2000))
        st.log_command(s, label, cmd, res.returncode)
        smbclient_files = [raw_dir / f"smbclient_list_{port}.txt"]
    for path in smbclient_files:
        try:
            text = path.read_text(errors="replace")[:300000]
        except OSError:
            continue
        _add_unique(ad["shares"], _parse_smbclient_shares(text))


def _parse_asrep_usernames(lines: list[str], candidates: list[str], domain: str) -> list[str]:
    found: list[str] = []
    cands = sorted(set(candidates), key=len, reverse=True)
    domain_l = (domain or "").lower()
    for line in lines:
        body = line.strip()
        m = re.match(r"^\$krb5asrep\$(?:\d+\$)?([^$]+)", body)
        token = (m.group(1) if m else body).split(":", 1)[0].strip()
        user_part = token.split("@", 1)[0].strip()
        matched = ""
        token_l = token.lower()
        for cand in cands:
            cl = cand.lower()
            if user_part.lower() == cl:
                matched = cand
                break
            if token_l.startswith(cl):
                rest = token_l[len(cl):]
                if not rest or not rest[0].isalnum() or (domain_l and rest.startswith(domain_l)):
                    matched = cand
                    break
        if not matched and user_part:
            matched = user_part
        if matched and matched not in found:
            found.append(matched)
    return found


def _normalize_ad_username(raw: str) -> str:
    """Normaliza una línea de lista de usuarios (DOMINIO\\user, user@dom, user:pass...)."""
    name = (raw or "").strip()
    if not name or name.startswith("#"):
        return ""
    name = name.split()[0]
    name = name.split(":", 1)[0].strip()
    if "\\" in name:
        name = name.rsplit("\\", 1)[-1].strip()
    if "@" in name:
        name = name.split("@", 1)[0].strip()
    if not name or " " in name or "/" in name or "\\" in name:
        return ""
    return name


def _load_ad_candidate_users(
    ad: dict, limit: int, users_file: str | None = None,
) -> list[str]:
    users: list[str] = []
    if users_file:
        for raw in _read_wordlist(users_file, limit=limit):
            name = _normalize_ad_username(raw)
            if name:
                _add_unique(users, [name], limit=limit)
            if len(users) >= limit:
                break
    _add_unique(users, ad.get("users", []), limit=limit)
    if not users_file:
        env = os.environ.get("HOPRECON_AD_USER_WORDLIST", "").strip()
        paths = [env] if env else AD_USER_WORDLIST_CANDIDATES
        for path in paths:
            for raw in _read_wordlist(path, limit=limit):
                name = _normalize_ad_username(raw)
                if name:
                    _add_unique(users, [name], limit=limit)
                if len(users) >= limit:
                    break
            if env:
                break
    _add_unique(users, AD_BUILTIN_USERS, limit=limit)
    return users[:limit]


def _run_asrep(
    ip: str, s: dict, label: str, ad: dict, domain: str,
    ports: set[int], services: set[str], users_file: str | None = None,
) -> None:
    if not domain:
        return
    has_krb = 88 in ports or bool(services & {"kerberos-sec", "kerberos"})
    if not has_krb:
        return
    script = _find_impacket_script("GetNPUsers.py")
    if not script:
        ad["notes"].append("GetNPUsers.py (impacket) no disponible; se omite AS-REP roasting")
        return
    known_users = (users_file or os.environ.get("HOPRECON_AD_USERS_FILE", "")).strip()
    if known_users:
        known_users = os.path.expanduser(known_users)
        if not os.path.isfile(known_users):
            ad["notes"].append(
                f"Fichero de usuarios no encontrado: {known_users}; se usa la lista por defecto"
            )
            known_users = ""
    limit = _env_int("HOPRECON_AD_USER_LIMIT", 200)
    candidates = _load_ad_candidate_users(ad, limit, known_users or None)
    if known_users:
        ad["notes"].append(f"AS-REP: usando lista de usuarios {known_users}")
    if not candidates:
        return
    tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", prefix="hoprecon-ad-users-")
    res = None
    try:
        for name in candidates:
            tmp.write(name + "\n")
        tmp.close()
        cmd = (
            f"python3 {quote(script)} {quote(domain + '/')} -dc-ip {quote(ip)} "
            f"-no-pass -usersfile {quote(tmp.name)} -format hashcat"
        )
        res = run_command(cmd, timeout=_env_int("HOPRECON_AD_KERB_TIMEOUT", 120))
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    if res is None:
        return
    combined = _clean((res.stdout or "") + ("\n" + res.stderr if res.stderr else ""))
    hashes = [line.strip() for line in combined.splitlines() if line.strip().startswith("$krb5asrep$")]
    asrep_users = _parse_asrep_usernames(hashes, candidates, domain)
    raw = "\n".join(
        hashes + [f"Probados {len(candidates)} usuarios; hashes AS-REP: {len(hashes)}"]
    ) + "\n"
    st.save_raw(ip, "ad_asrep.txt", raw)
    st.log_command(s, label, cmd, res.returncode)
    if hashes:
        _add_unique(ad["asrep_users"], asrep_users or [f"hash_{i + 1}" for i in range(len(hashes))])
        st.add_finding(
            s, label,
            f"AS-REP Roasting: {len(hashes)} usuario(s) sin preautenticación Kerberos",
            detail="Usuarios: " + (", ".join(asrep_users[:60]) if asrep_users else "(ver raw/ad_asrep.txt)")
            + "\nHashes guardados en raw/ad_asrep.txt",
            severity="high",
        )
    else:
        st.add_finding(
            s, label,
            f"GetNPUsers probó {len(candidates)} usuarios sin encontrar cuentas AS-REP roastables",
            detail=(res.stderr or "").strip()[:400] if res.returncode != 0 else "",
        )


def enum_ad(ip: str, s: dict, users_file: str | None = None) -> None:
    label = "enum_ad"
    ad = _ad_state(s)
    ports, services = _ad_port_info(s)
    root_dse_ad = False

    domain = str(ad.get("domain", "") or "").strip().lower()
    base_dn = str(ad.get("base_dn", "") or "").strip()
    if domain and domain.upper() in NON_AD_DOMAINS:
        domain = ""
    if not domain and base_dn:
        domain = _dn_to_domain(base_dn)
    if not base_dn and domain:
        base_dn = _domain_to_dn(domain)

    # 1) LDAP RootDSE (anónimo). Da dominio, base DN, hostname del DC y
    #    confirma que el LDAP es Active Directory.
    urls = _ldap_urls(ip, ports, services)
    root_attrs: dict[str, list[str]] = {}
    if urls:
        if not (tool_available("ldapsearch") or tool_available("nmap")):
            ad["notes"].append("Ni ldapsearch ni nmap disponibles; se omite LDAP RootDSE")
        else:
            for url in urls:
                attrs = _ldap_rootdse(ip, s, label, url)
                if attrs:
                    root_attrs = attrs
                    ad["ldap_url"] = url
                    ad["ldap_anonymous"] = True
                    _add_unique(ad["sources"], ["ldap-rootdse"])
                    break
    if not ad.get("ldap_url") and urls:
        ad["ldap_url"] = urls[0]

    if root_attrs:
        root_dn = _ldif_first(root_attrs, "rootDomainNamingContext")
        default_dn = _ldif_first(root_attrs, "defaultNamingContext")
        if default_dn:
            base_dn = default_dn
        elif root_dn:
            base_dn = root_dn
        ldap_domain = _dn_to_domain(root_dn or default_dn)
        if ldap_domain:
            domain = ldap_domain
        dns_host = _ldif_first(root_attrs, "dnsHostName")
        if dns_host:
            if not ad.get("dc_hostname"):
                ad["dc_hostname"] = dns_host.split(".", 1)[0]
            if not ad.get("fqdn"):
                ad["fqdn"] = dns_host
        naming_contexts = _ldif_values(root_attrs, "namingContexts")
        if any(ctx.upper().startswith("DC=") for ctx in naming_contexts):
            root_dse_ad = True
        sasl = _ldif_values(root_attrs, "supportedSASLMechanisms")
        if "GSSAPI" in sasl or "GSS-SPNEGO" in sasl:
            root_dse_ad = True
        if base_dn.upper().startswith("DC=") or root_dn.upper().startswith("DC="):
            root_dse_ad = True
        for key in ("domainFunctionality", "forestFunctionality", "domainControllerFunctionality"):
            val = _ldif_first(root_attrs, key)
            if val:
                ad["notes"].append(f"LDAP {key}: {val}")
        if domain and not ad.get("netbios_domain"):
            ad["netbios_domain"] = domain.split(".", 1)[0].upper()
        if domain:
            ad["domain"] = domain
        if base_dn:
            ad["base_dn"] = base_dn

    if base_dn:
        ad["base_dn"] = base_dn
    if domain:
        ad["domain"] = domain
    if not ad.get("base_dn") and ad.get("domain"):
        ad["base_dn"] = _domain_to_dn(str(ad["domain"]))

    # 2) Consultas LDAP anónimas de usuarios/grupos/equipos.
    if ad.get("ldap_url") and ad.get("base_dn") and tool_available("ldapsearch"):
        _enumerate_ldap(ip, s, label, str(ad["ldap_url"]), str(ad["base_dn"]), ad)
    elif urls and not tool_available("ldapsearch"):
        ad["notes"].append("ldapsearch no disponible; se omite enumeración LDAP")
    elif urls and not ad.get("base_dn"):
        ad["notes"].append(
            "LDAP: no se obtuvo base DN por RootDSE (¿requiere autenticación o no responde?); "
            "se omite la búsqueda anónima"
        )

    # 3) SMB: enum4linux/smbclient ya ejecutados + rpcclient + lookupsid.
    has_smb = 445 in ports or 139 in ports or bool(
        services & {"smb", "microsoft-ds", "netbios-ssn"}
    )
    if has_smb:
        smb_before = (
            len(ad["users"]), len(ad["groups"]), len(ad["shares"]),
            bool(ad.get("domain_sid")),
        )
        _import_smb_raw(ip, s, label, ad, ports)
        if tool_available("rpcclient"):
            _run_rpcclient(ip, s, label, ad)
        elif not ad.get("users"):
            ad["notes"].append("rpcclient no disponible; se omite enumeración RPC/SAMR")
        if not ad.get("users") and _find_impacket_script("lookupsid.py"):
            _run_lookupsid(ip, s, label, ad)
        smb_after = (
            len(ad["users"]), len(ad["groups"]), len(ad["shares"]),
            bool(ad.get("domain_sid")),
        )
        if smb_after != smb_before:
            _add_unique(ad["sources"], ["smb"])

    domain = str(ad.get("domain", "") or "").strip().lower()
    domain_ok = bool(domain and domain.upper() not in NON_AD_DOMAINS)
    if domain_ok and not ad.get("base_dn"):
        ad["base_dn"] = _domain_to_dn(domain)

    has_kerberos = 88 in ports or bool(services & {"kerberos-sec", "kerberos"})
    has_ldap = bool(ports & {389, 636, 3268, 3269}) or bool(
        services & {"ldap", "ldaps", "ldapssl"}
    )
    has_smb = 445 in ports or 139 in ports or bool(
        services & {"smb", "microsoft-ds", "netbios-ssn"}
    )
    ad["detected"] = bool(
        domain_ok
        or root_dse_ad
        or ad.get("domain_sid")
        or (has_kerberos and (has_ldap or has_smb))
    )

    # 4) AS-REP roasting sin credenciales (GetNPUsers + lista de usuarios).
    _run_asrep(ip, s, label, ad, domain, ports, services, users_file=users_file)

    # 5) Resumen en raw y hallazgos.
    summary_lines = [
        f"Active Directory detectado: {'sí' if ad.get('detected') else 'no'}",
        f"Dominio: {ad.get('domain') or '(desconocido)'}",
        f"Dominio NetBIOS: {ad.get('netbios_domain') or '-'}",
        f"Forest: {ad.get('forest') or '-'}",
        f"DC/host: {ad.get('dc_hostname') or ad.get('fqdn') or '-'}",
        f"Base DN: {ad.get('base_dn') or '-'}",
        f"LDAP URL: {ad.get('ldap_url') or '-'}",
        f"LDAP anónimo: {'sí' if ad.get('ldap_anonymous') else 'no'}",
        f"Firma SMB: {ad.get('smb_signing') or '-'}",
        f"Domain SID: {ad.get('domain_sid') or '-'}",
        f"Usuarios ({len(ad.get('users', []))}): {', '.join(ad.get('users', [])[:80])}",
        f"Grupos ({len(ad.get('groups', []))}): {', '.join(ad.get('groups', [])[:80])}",
        f"Equipos ({len(ad.get('computers', []))}): {', '.join(ad.get('computers', [])[:80])}",
        f"Recursos SMB ({len(ad.get('shares', []))}): {', '.join(ad.get('shares', [])[:80])}",
        f"Usuarios AS-REP ({len(ad.get('asrep_users', []))}): {', '.join(ad.get('asrep_users', [])[:80])}",
        f"Fuentes: {', '.join(ad.get('sources', []))}",
        "Notas: " + " | ".join(ad.get("notes", [])[:20]),
    ]
    st.save_raw(ip, "ad_summary.txt", "\n".join(summary_lines) + "\n")

    if ad.get("detected") or ad.get("domain"):
        summary = "Active Directory detectado"
        if ad.get("domain"):
            summary += f": dominio {ad['domain']}"
        if ad.get("dc_hostname") or ad.get("fqdn"):
            summary += f", DC/host {ad.get('dc_hostname') or ad.get('fqdn')}"
        detail = "\n".join(
            f"{key}: {ad.get(key)}"
            for key in ("base_dn", "ldap_url", "smb_signing", "domain_sid")
            if ad.get(key)
        )
        if ad.get("ldap_anonymous"):
            detail = (detail + "\n" if detail else "") + "LDAP anónimo: sí"
        st.add_finding(s, label, summary, detail=detail.strip())
    else:
        st.add_finding(
            s, label,
            "No se detectan indicadores claros de Active Directory "
            "(sin LDAP/Kerberos/dominio SMB identificado)",
        )

    if ad.get("users"):
        st.add_finding(
            s, label,
            f"Usuarios AD/SMB enumerados ({len(ad['users'])}): "
            f"{', '.join(ad['users'][:20])}",
            detail="\n".join(ad["users"][:200]),
        )
    if ad.get("groups"):
        st.add_finding(
            s, label,
            f"Grupos AD/SMB enumerados ({len(ad['groups'])}): "
            f"{', '.join(ad['groups'][:20])}",
            detail="\n".join(ad["groups"][:200]),
        )
    if ad.get("computers"):
        st.add_finding(
            s, label,
            f"Equipos AD enumerados ({len(ad['computers'])}): "
            f"{', '.join(ad['computers'][:15])}",
            detail="\n".join(ad["computers"][:200]),
        )
    if ad.get("shares"):
        st.add_finding(
            s, label,
            f"Recursos SMB visibles ({len(ad['shares'])}): "
            f"{', '.join(ad['shares'][:10])}",
            detail="\n".join(ad["shares"][:100]),
        )
    if ad.get("smb_signing"):
        low = str(ad["smb_signing"]).lower()
        if "not required" in low or "disabled" in low:
            st.add_finding(
                s, label,
                f"SMB signing débil: {ad['smb_signing']}",
                severity="medium",
            )
    if ad.get("ldap_anonymous") and (
        ad.get("users") or ad.get("groups") or ad.get("computers")
    ):
        st.add_finding(
            s, label,
            f"LDAP permite enumeración anónima en {ad.get('ldap_url') or 'LDAP'}",
            detail=(
                f"Usuarios: {len(ad.get('users', []))}, grupos: {len(ad.get('groups', []))}, "
                f"equipos: {len(ad.get('computers', []))}"
            ),
            severity="medium",
        )

    st.mark_done(s, label)


# ---------------------------------------------------------------------------
# Otros servicios
# ---------------------------------------------------------------------------

def enum_smb(ip: str, port: int, s: dict) -> None:
    label = f"enum_smb:{port}"

    tool = "enum4linux-ng" if tool_available("enum4linux-ng") else (
        "enum4linux" if tool_available("enum4linux") else None
    )
    if tool:
        cmd = f"{tool} -A {quote(ip)}"
        res = run_command(cmd, timeout=180)
        st.save_raw(ip, f"{tool}_{port}.txt", res.stdout + res.stderr)
        st.log_command(s, label, cmd, res.returncode)
        if res.stdout.strip():
            st.add_finding(s, label, f"{tool} ejecutado, revisa raw/{tool}_{port}.txt")
    else:
        _note_missing(s, label, "enum4linux-ng", "la enumeración SMB con enum4linux")

    if tool_available("smbclient"):
        cmd2 = f"smbclient -L {quote(ip)} -N"
        res2 = run_command(cmd2, timeout=60)
        st.save_raw(ip, f"smbclient_list_{port}.txt", res2.stdout + res2.stderr)
        st.log_command(s, label, cmd2, res2.returncode)
        if res2.stdout.strip() or res2.stderr.strip():
            st.add_finding(
                s, label,
                "smbclient -L ejecutado, revisa raw/smbclient_list_{}.txt".format(port),
                detail=(res2.stdout or res2.stderr).strip()[:1000],
            )

        shares = _disk_share_names(res2.stdout + res2.stderr)
        if shares:
            _download_smb_shares(ip, port, s, label, shares)
    else:
        _note_missing(s, label, "smbclient", "el listado de recursos SMB")

    st.mark_done(s, label)


def _dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def _download_smb_shares(ip: str, port: int, s: dict, label: str, shares: list[str]) -> None:
    """
    Intenta descargar (sin credenciales) cada recurso Disk no-admin con
    `smbclient -N ... recurse;mget *`, acotado por nº de shares/tiempo, y
    pasa lo descargado por el escáner de secretos. Un share que requiera
    autenticación simplemente falla rápido (smbclient devuelve error de
    acceso) y se anota sin más.

    A diferencia de FTP, `smbclient mget` no tiene forma nativa de topar
    bytes por fichero antes de bajarlo (no hay equivalente a comprobar
    `ftp.size()` primero). Por eso, tras cada share, medimos lo ya bajado
    en disco y si se dispara muy por encima del presupuesto normal,
    dejamos de procesar shares siguientes (no podemos deshacer lo ya
    bajado del share actual, pero sí evitar que un segundo/tercer share
    igual de grande siga llenando el disco).
    """
    max_shares = _env_int("HOPRECON_SMB_MAX_SHARES", 10)
    timeout = _env_int("HOPRECON_SMB_SHARE_TIMEOUT", 90)
    # Margen de tolerancia sobre MAX_TOTAL_BYTES: un único mget ya puede
    # haberse pasado del presupuesto antes de que podamos medirlo, así que
    # el corte real ocurre "un share tarde"; el margen es solo para no
    # cortar agresivamente por unos pocos bytes de más.
    hard_cap = _env_int("HOPRECON_LOOT_MAX_BYTES", loot.MAX_TOTAL_BYTES) * 3
    dest_root = loot.loot_dir(ip, f"smb_{port}")
    all_downloaded: list[Path] = []
    budget = loot.DownloadBudget(
        max_files=_env_int("HOPRECON_LOOT_MAX_FILES", loot.MAX_FILES),
        max_total_bytes=_env_int("HOPRECON_LOOT_MAX_BYTES", loot.MAX_TOTAL_BYTES),
    )

    for share in shares[:max_shares]:
        if _dir_size(dest_root) > hard_cap:
            st.add_finding(
                s, label,
                f"Descarga SMB detenida: se superó el límite de tamaño ({hard_cap} bytes) "
                f"antes de llegar al share '{share}'; quedan shares sin procesar",
                severity="medium",
            )
            break
        share_dest = dest_root / share
        share_dest.mkdir(parents=True, exist_ok=True)
        cmd = (
            f"smbclient {quote('//' + ip + '/' + share)} -N "
            f"-c {quote('recurse ON;prompt OFF;mget *')}"
        )
        res = run_command(f"cd {quote(str(share_dest))} && {cmd}", timeout=timeout)
        st.save_raw(ip, f"smbclient_mget_{port}_{share}.txt", res.stdout + res.stderr)
        st.log_command(s, f"{label}:{share}", cmd, res.returncode)

        downloaded = [p for p in share_dest.rglob("*") if p.is_file()]
        if downloaded:
            all_downloaded.extend(downloaded)
        elif "NT_STATUS_ACCESS_DENIED" in (res.stdout + res.stderr):
            st.add_finding(s, label, f"Share '{share}': acceso anónimo denegado")

    if all_downloaded:
        extracted = loot.extract_archives_in(dest_root, budget=budget)
        st.add_finding(
            s, label,
            f"{len(all_downloaded)} fichero(s) descargados de shares SMB sin credenciales"
            + (f", {len(extracted)} extraído(s) de archivos comprimidos" if extracted else ""),
            detail="\n".join(str(p.relative_to(dest_root)) for p in all_downloaded[:100]),
            severity="high",
        )
        hits = secrets.scan_tree(dest_root, source_prefix=f"smb://{ip}:{port}/")
        _record_secret_hits(s, ip, label, hits)
        _record_candidate_usernames(s, dest_root)


def _record_secret_hits(s: dict, ip: str, label: str, hits: list) -> None:
    """
    Vuelca los SecretHit encontrados (lib/secrets.py) en el state: un
    finding por severidad agregada y una entrada en credentials por cada
    hallazgo que lleve un valor aislado (password/key concretos), para que
    report.py y una futura fase de "reutilización de credenciales" puedan
    recogerlos sin volver a grepear nada.
    """
    hits = secrets.dedupe(hits)
    if not hits:
        return
    by_sev: dict = {"critical": 0, "high": 0, "medium": 0}
    for h in hits:
        by_sev[h.severity] = by_sev.get(h.severity, 0) + 1
        if h.value:
            cred = {
                "service": label,
                "user": "",
                "secret": h.value,
                "source": f"{h.source}:{h.line_no} ({h.pattern})",
            }
            if cred not in s["credentials"]:
                s["credentials"].append(cred)
    summary = ", ".join(f"{n} {sev}" for sev, n in by_sev.items() if n)
    detail_lines = [f"[{h.severity}] {h.pattern} @ {h.source}:{h.line_no}: {h.context}" for h in hits[:50]]
    st.add_finding(
        s, label,
        f"Posibles credenciales/secretos en ficheros descargados ({summary})",
        detail="\n".join(detail_lines),
        severity="critical" if by_sev.get("critical") else "high",
    )


def _record_candidate_usernames(s: dict, root: Path) -> None:
    """
    Guarda en state["candidate_usernames"] los usuarios "con pinta de
    cuenta real" vistos en ficheros descargados (passwd/shadow). No son
    secretos por sí mismos, pero la fase de acceso (phases/access.py) los
    usa para emparejar con contraseñas sin usuario conocido.
    """
    users = secrets.scan_tree_usernames(root)
    if not users:
        return
    existing = s.setdefault("candidate_usernames", [])
    for u in users:
        if u not in existing:
            existing.append(u)


def _ftp_walk(ftp: "ftplib.FTP", dest: Path, budget: "loot.DownloadBudget", max_depth: int = 4) -> list[Path]:
    """
    Descarga recursivamente el árbol FTP actual dentro de `dest`, acotado
    por `budget` (nº de ficheros / bytes totales) y `max_depth`. No sigue
    symlinks ni asume un formato de LIST concreto: distingue directorio de
    fichero intentando `cwd()` sobre cada entrada (funciona igual en
    servidores Unix y Windows/IIS, al contrario que parsear el texto de
    LIST a mano).
    """
    downloaded: list[Path] = []
    if max_depth <= 0 or not budget.allow():
        return downloaded
    try:
        names = ftp.nlst()
    except Exception:
        return downloaded

    for name in names:
        if name in (".", ".."):
            continue
        # `name` es lo que viene de nlst() y se usa TAL CUAL para los
        # comandos FTP (cwd/RETR necesitan la ruta que entiende el
        # servidor). Para la ruta LOCAL en disco, en cambio, nunca hay que
        # usar `name` directamente: algunos servidores devuelven rutas
        # absolutas o con "../" en nlst, y `dest / name` con pathlib
        # DESCARTA `dest` por completo si `name` es absoluto (ej.
        # "/etc/passwd"), escribiendo fuera del directorio de loot. Usamos
        # solo el último componente (basename) para el disco.
        safe_name = Path(name).name
        if not safe_name or safe_name in (".", ".."):
            continue
        if not budget.allow():
            break
        cwd_before = ftp.pwd()
        is_dir = False
        try:
            ftp.cwd(name)
            is_dir = True
            ftp.cwd(cwd_before)
        except Exception:
            is_dir = False

        if is_dir:
            sub_dest = dest / safe_name
            sub_dest.mkdir(parents=True, exist_ok=True)
            try:
                ftp.cwd(name)
                downloaded.extend(_ftp_walk(ftp, sub_dest, budget, max_depth - 1))
            finally:
                ftp.cwd(cwd_before)
            continue

        try:
            size = ftp.size(name) or 0
        except Exception:
            size = 0
        if size and size > loot.MAX_FILE_BYTES:
            continue
        if not budget.allow(size):
            break
        local_path = dest / safe_name
        try:
            with local_path.open("wb") as fh:
                ftp.retrbinary(f"RETR {name}", fh.write, blocksize=65536)
        except Exception:
            local_path.unlink(missing_ok=True)
            continue
        actual_size = local_path.stat().st_size if local_path.exists() else 0
        budget.record(actual_size)
        downloaded.append(local_path)

    return downloaded


def enum_ftp(ip: str, port: int, s: dict) -> None:
    label = f"enum_ftp:{port}"
    welcome = ""
    details = ""
    ok = False
    downloaded: list[Path] = []
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=10)
        welcome = ftp.getwelcome()
        ftp.login("anonymous", "anonymous@")
        ok = True
        try:
            listing = ftp.nlst()
            details = "Archivos:\n" + "\n".join(listing[:100])
        except Exception as e:
            details = f"Login OK pero no se pudo listar: {e}"

        if ok:
            dest = loot.loot_dir(ip, f"ftp_{port}")
            budget = loot.DownloadBudget(
                max_files=_env_int("HOPRECON_LOOT_MAX_FILES", loot.MAX_FILES),
                max_total_bytes=_env_int("HOPRECON_LOOT_MAX_BYTES", loot.MAX_TOTAL_BYTES),
            )
            try:
                downloaded = _ftp_walk(ftp, dest, budget)
            except Exception as e:
                details += f"\nDescarga incompleta: {e}"
        ftp.quit()
    except Exception as e:
        details = f"Error: {e}"

    st.save_raw(ip, f"ftp_anon_{port}.txt", (f"welcome: {welcome}\n" if welcome else "") + details)
    st.log_command(s, label, f"python3 ftplib anonymous login {ip}:{port}", 0 if ok else 1)
    if ok:
        st.add_finding(s, label, "FTP permite login anónimo", detail=details, severity="high")
    else:
        st.add_finding(s, label, f"FTP en {port}: login anónimo no exitoso", detail=details)

    if downloaded:
        dest = loot.loot_dir(ip, f"ftp_{port}")
        extracted = loot.extract_archives_in(dest, budget=budget)
        st.add_finding(
            s, label,
            f"{len(downloaded)} fichero(s) descargados por FTP anónimo"
            + (f", {len(extracted)} extraído(s) de archivos comprimidos" if extracted else ""),
            detail="\n".join(str(p.relative_to(dest)) for p in downloaded[:100]),
        )
        hits = secrets.scan_tree(dest, source_prefix=f"ftp://{ip}:{port}/")
        _record_secret_hits(s, ip, label, hits)
        _record_candidate_usernames(s, dest)

    st.mark_done(s, label)


def _tcp_banner(ip: str, port: int, timeout: float = 5.0) -> tuple[str, str | None]:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(4096)
            except socket.timeout:
                data = b""
            try:
                sock.sendall(b"\r\n")
                data += sock.recv(4096)
            except Exception:
                pass
            return data.decode("utf-8", "replace"), None
    except Exception as e:
        return "", str(e)


def enum_generic(ip: str, port: int, service: str, s: dict) -> None:
    """Para servicios sin regla específica: al menos deja una captura de banner."""
    label = f"enum_generic:{port}"
    banner, err = _tcp_banner(ip, port)
    st.save_raw(ip, f"banner_{port}.txt", banner if err is None else f"ERROR: {err}")
    st.log_command(s, label, f"python3 socket banner grab {ip}:{port}", 0 if err is None else 1)
    if banner.strip():
        st.add_finding(
            s, label,
            f"Servicio {service} en {port}: banner capturado",
            detail=banner.strip()[:1000],
        )
    else:
        st.add_finding(
            s, label,
            f"Servicio {service} en {port}: sin regla específica y sin banner legible",
            detail=err or "",
        )
    st.mark_done(s, label)


DISPATCH = {
    "http": lambda ip, port, s: enum_http(ip, port, s, https=False),
    "https": lambda ip, port, s: enum_http(ip, port, s, https=True),
    "smb": enum_smb,
    "ftp": enum_ftp,
}


def run(
    ip: str,
    only_service: str | None = None,
    only_port: int | None = None,
    force: bool = False,
    users_file: str | None = None,
) -> dict:
    s = st.load(ip)
    ports = s.get("ports", [])
    if not ports:
        print("[enum] no hay puertos en state.json; ejecuta antes phases/recon.py")
        return s

    wanted = _service_key(only_service) if only_service else None
    if wanted in ("ad", "ldap", "kerberos"):
        wanted = "ad"

    for p in ports:
        port = p["port"]
        service = p.get("service", "")
        key = _service_key(service)

        if only_port and port != only_port:
            continue
        if wanted == "ad":
            # Active Directory se enumera de forma conjunta al final.
            continue
        if wanted:
            if key != wanted and not (wanted == "http" and key == "https"):
                continue
        if key in ("ldap", "kerberos"):
            # Los cubre enum_ad (LDAP/Kerberos/AD), no un banner grab suelto.
            continue

        if key in ("http", "https", "smb", "ftp"):
            label_prefix = f"enum_{key}:{port}"
        else:
            label_prefix = f"enum_generic:{port}"
        if not force and label_prefix in s.get("services_done", []):
            print(f"[enum] {label_prefix} ya hecho, salto")
            continue

        print(f"[enum] puerto {port} ({service})...")
        handler = DISPATCH.get(key)
        if handler:
            handler(ip, port, s)
        else:
            enum_generic(ip, port, service, s)

        st.save(ip, s)

    ad_needed = wanted == "ad" or (wanted is None and _ad_indicators(s))
    if only_port and wanted is None and only_port not in AD_PORTS:
        ad_needed = False
    if ad_needed:
        if not force and "enum_ad" in s.get("services_done", []):
            print("[enum] enum_ad ya hecho, salto")
        else:
            print("[enum] enumeración Active Directory (LDAP/Kerberos/SMB)...")
            enum_ad(ip, s, users_file=users_file)
            st.save(ip, s)

    print(f"[enum] hecho. Estado actualizado en {st.target_dir(ip) / 'state.json'}")
    return s


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument(
        "--service",
        help="enumerar solo este servicio (http, https, smb, ftp, ad; ldap/kerberos equivalen a ad)",
    )
    parser.add_argument("--port", type=int, help="enumerar solo este puerto")
    parser.add_argument("--force", action="store_true", help="repite la enumeración aunque ya estuviera marcada como hecha")
    parser.add_argument("--domain", help="dominio base para vhosts/subdominios (equivale a HOPRECON_DOMAIN)")
    parser.add_argument(
        "--users-file", "--userlist", dest="users_file", default=None,
        help="fichero con usuarios conocidos (uno por línea) para AD/AS-REP; equivale a HOPRECON_AD_USERS_FILE",
    )
    parser.add_argument(
        "--mask", "--enmask", "--anonymize", dest="mask", action="store_true",
        help="relanza bajo proxychains para enmascarar la IP (requiere proxychains configurado)",
    )
    args = parser.parse_args()
    if args.mask:
        os.environ["HOPRECON_PROXY"] = "1"
    proxy.maybe_reexec(__file__, sys.argv[1:])
    if proxy.active():
        print(f"[proxy] modo máscara activo: {proxy.describe()}")
    if args.domain:
        os.environ["HOPRECON_DOMAIN"] = args.domain.strip().strip(".")
    users_file = None
    if args.users_file:
        users_file = os.path.expanduser(args.users_file)
        if not os.path.isfile(users_file):
            parser.error(f"no existe el fichero de usuarios: {args.users_file}")
    run(args.ip, args.service, args.port, force=args.force, users_file=users_file)
