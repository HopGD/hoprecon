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
import ftplib
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

from lib import state as st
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


# ---------------------------------------------------------------------------
# Utilidades de configuración / wordlists
# ---------------------------------------------------------------------------

def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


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
            base_url.rstrip("/") + h["path"],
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

    if tool == "gobuster":
        cmd = f"gobuster dir -u {q_url} -w {q_wl} -t 40 -q -b 404,429{host_opt}{tls}"
        if wl_size is not None:
            cmd += f" --exclude-length {wl_size}"
        if wildcard:
            cmd += " --wildcard"
        return cmd, tool
    if tool == "feroxbuster":
        cmd = (
            f"feroxbuster -u {q_url} -w {q_wl} -q --no-state -t 40 "
            f"--filter-status 404,429{host_opt}{tls}"
        )
        if wl_size is not None:
            cmd += f" --filter-size {wl_size}"
        return cmd, tool
    if tool == "ffuf":
        cmd = (
            f"ffuf -u {fuzz_url} -w {q_wl} "
            f"-mc 200,204,301,302,307,401,403,405,500 -ac -t 40 -timeout 10"
            f"{host_opt}{tls}"
        )
        if wl_size is not None:
            cmd += f" -fs {wl_size}"
        return cmd, tool
    if tool == "wfuzz":
        cmd = f"wfuzz -w {q_wl} -o raw --hc 404,429 -t 40 -u {fuzz_url}{host_opt}{tls}"
        if wl_size is not None:
            cmd += f" --hh {wl_size}"
        return cmd, tool
    if tool == "dirb":
        cmd = f"dirb {q_url} {q_wl} -S -r -N 404{host_opt}{tls}"
        return cmd, tool
    cmd = (
        f"dirsearch -u {q_url} -w {q_wl} --format=plain -q "
        f"--exclude-status=404,429 --threads=40{host_opt}{tls}"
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
) -> list[dict]:
    """Sondeo HTTP en Python puro por si no hay herramientas de directorios."""
    paths = list(FALLBACK_PATHS)
    wordlist = _resolve_wordlist()
    for p in _read_wordlist(wordlist, limit=_env_int("HOPRECON_FALLBACK_PATHS", 2000)):
        if p not in paths:
            paths.append(p)

    if wildcard is None:
        wildcard = _detect_wildcard(base_url, host_header)

    def probe(path: str):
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
            "path": "/" + path.lstrip("/"),
            "status": status,
            "size": len(body),
            "url": url,
            "location": _header(_headers, "Location"),
        }

    hits = []
    with ThreadPoolExecutor(max_workers=30) as pool:
        futures = [pool.submit(probe, p) for p in paths]
        for fut in as_completed(futures):
            item = fut.result()
            if item:
                hits.append(item)
    hits.sort(key=lambda h: (h["status"], h["path"]))
    raw = "\n".join(
        f"{h['path']}  [{h['status']}]  {h['size']} bytes" for h in hits
    ) or "(sin rutas encontradas en el sondeo fallback)"
    st.save_raw(ip, f"paths_fallback_{port}.txt", raw)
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
) -> list[dict]:
    wordlist = _resolve_wordlist()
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
        return _fallback_path_probe(ip, port, base_url, label, s, host_header, wildcard)

    if not wordlist:
        st.add_finding(
            s, label,
            f"'{tool}' disponible pero no se encontró wordlist (define HOPRECON_WORDLIST); "
            "se usa sondeo HTTP en Python con lista de rutas comunes",
            severity="low",
        )
        return _fallback_path_probe(ip, port, base_url, label, s, host_header, wildcard)

    tool_wl = _tool_wordlist(wordlist)
    cmd, parser_key = _dir_tool_command(tool, base_url, tool_wl, is_https, host_header, wildcard)
    extra = f" [Host: {host_header}]" if host_header else ""
    print(f"[enum] {tool} ({wordlist}){extra}...")
    if timeout is None:
        timeout = _env_int("HOPRECON_DIR_TIMEOUT", 600)
    res = run_command(cmd, timeout=timeout)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    raw_filtered = _filter_dir_raw(tool, combined)
    st.save_raw(ip, f"{tool}_{port}{'_' + host_header if host_header else ''}.txt", raw_filtered)
    st.log_command(s, label, cmd, res.returncode)

    hits = _filter_hits(_parse_dir_hits(parser_key, combined), wildcard)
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
        return _fallback_path_probe(ip, port, base_url, label, s, host_header, wildcard)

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
    workers = min(40, max(8, len(cleaned)))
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
        with ThreadPoolExecutor(max_workers=40) as pool:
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
        _enum_directories(
            ip, port, base_url, f"{label}:vhost={host}", s, is_https,
            host_header=host, timeout=timeout,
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
    _enum_directories(ip, port, base_url, label, s, is_https=https, host_header=primary_host)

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
    else:
        _note_missing(s, label, "smbclient", "el listado de recursos SMB")

    st.mark_done(s, label)


def enum_ftp(ip: str, port: int, s: dict) -> None:
    label = f"enum_ftp:{port}"
    welcome = ""
    details = ""
    ok = False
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
        ftp.quit()
    except Exception as e:
        details = f"Error: {e}"

    st.save_raw(ip, f"ftp_anon_{port}.txt", (f"welcome: {welcome}\n" if welcome else "") + details)
    st.log_command(s, label, f"python3 ftplib anonymous login {ip}:{port}", 0 if ok else 1)
    if ok:
        st.add_finding(s, label, "FTP permite login anónimo", detail=details, severity="high")
    else:
        st.add_finding(s, label, f"FTP en {port}: login anónimo no exitoso", detail=details)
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


def run(ip: str, only_service: str | None = None, only_port: int | None = None, force: bool = False) -> dict:
    s = st.load(ip)
    ports = s.get("ports", [])
    if not ports:
        print("[enum] no hay puertos en state.json; ejecuta antes phases/recon.py")
        return s

    wanted = _service_key(only_service) if only_service else None

    for p in ports:
        port = p["port"]
        service = p.get("service", "")
        key = _service_key(service)

        if only_port and port != only_port:
            continue
        if wanted:
            if key != wanted and not (wanted == "http" and key == "https"):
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

    print(f"[enum] hecho. Estado actualizado en {st.target_dir(ip) / 'state.json'}")
    return s


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument("--service", help="enumerar solo este servicio (http, https, smb, ftp...)")
    parser.add_argument("--port", type=int, help="enumerar solo este puerto")
    parser.add_argument("--force", action="store_true", help="repite la enumeración aunque ya estuviera marcada como hecha")
    parser.add_argument("--domain", help="dominio base para vhosts/subdominios (equivale a HOPRECON_DOMAIN)")
    args = parser.parse_args()
    if args.domain:
        os.environ["HOPRECON_DOMAIN"] = args.domain.strip().strip(".")
    run(args.ip, args.service, args.port, force=args.force)
