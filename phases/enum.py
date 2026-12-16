#!/usr/bin/env python3
"""
Fase 2: Enumeración por servicio. Dado el state.json que dejó recon.py,
decide deterministamente (sin LLM) qué herramientas y comprobaciones tocar
según el puerto/servicio, y las ejecuta en el entorno actual.

Para HTTP/HTTPS hace, en este orden:
  1. Descarga la home (status, cabeceras, título, tamaño, hostnames/enlaces).
  2. whatweb / nikto si están instalados.
  3. Descubrimiento de directorios/ficheros (gobuster, feroxbuster, ffuf,
     dirb o dirsearch). Si no hay ninguna herramienta o falla, usa un
     sondeo HTTP en Python con una lista de rutas comunes.
  4. Descubrimiento de vhosts/subdominios por cabecera Host contra la IP,
     comparando con la respuesta base.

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
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from lib import state as st
from lib.exec_cmd import find_first_file, quote, run_command, tool_available

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/root/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/home/kali/wordlists/dirbuster/directory-list-2.3-medium.txt",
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
]

VHOST_NAMES = [
    "www", "admin", "dev", "test", "staging", "stage", "api", "app", "blog",
    "mail", "webmail", "vpn", "internal", "intranet", "portal", "git", "gitlab",
    "jenkins", "ci", "cdn", "static", "assets", "shop", "store", "forum",
    "wiki", "docs", "beta", "demo", "sandbox", "secure", "sso", "auth",
    "login", "dashboard", "panel", "manage", "manager", "db", "dbadmin",
    "sql", "monitor", "monitoring", "metrics", "graphql", "upload", "files",
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9._-]+)", re.I)
IGNORED_HOSTS = {
    "w3.org", "www.w3.org", "schemas.xmlsoap.org", "google.com", "googleapis.com",
    "gstatic.com", "cloudflare.com", "jquery.com", "bootstrapcdn.com",
}
COMMON_DOMAINS = {"localhost", "local", "localdomain"}


DIR_TOOL_ORDER = ("wfuzz", "gobuster", "feroxbuster", "ffuf", "dirb", "dirsearch")


def _resolve_wordlist() -> str | None:
    env = os.environ.get("HOPRECON_WORDLIST", "").strip()
    candidates = ([env] if env else []) + WORDLIST_CANDIDATES
    return find_first_file(candidates)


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


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib)
# ---------------------------------------------------------------------------

def _http_opener():
    ctx = ssl._create_unverified_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _http_get(url: str, headers: dict | None = None, timeout: int = 10, limit: int = 200000):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "HopRecon/1.0", **(headers or {})},
    )
    try:
        with _http_opener().open(req, timeout=timeout) as resp:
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
    location = _header(headers, "Location")
    if location:
        m = URL_HOST_RE.search(location)
        if m:
            host = m.group(1).lower().strip(".")
            if host and host != ip and host not in IGNORED_HOSTS and host not in found:
                found.append(host)
    return found[:10]


def _sig(status: int | None, body: str) -> tuple:
    return (
        status,
        len(body),
        hashlib.sha1((body or "").encode("utf-8", "replace")).hexdigest()[:12],
    )


def _parse_dir_hits(tool: str, stdout: str) -> list[str]:
    lines = [l.strip() for l in stdout.splitlines() if l.strip()]
    if tool == "gobuster":
        return [l for l in lines if "(Status:" in l or l.startswith("/")]
    if tool == "feroxbuster":
        return [l for l in lines if re.match(r"^\d{3}\s", l)]
    if tool == "ffuf":
        return [l for l in lines if "Status:" in l or "::" in l]
    if tool == "wfuzz":
        # Ejemplo: 000000001:   200        5 L      10 W       20 Ch       "admin"
        return [l for l in lines if re.match(r"^\d+:\s+\d{3}\s", l)]
    if tool == "dirb":
        return [l for l in lines if "CODE:" in l or "(CODE:" in l]
    return [l for l in lines if re.search(r"\b(200|204|301|302|307|401|403|405|500)\b", l)]


def _dir_tool_command(tool: str, base_url: str, wordlist: str, is_https: bool) -> tuple[str, str]:
    q_url = quote(base_url)
    q_wl = quote(wordlist)
    tls = " -k" if is_https else ""
    fuzz_url = quote(base_url.rstrip("/") + "/FUZZ")
    if tool == "wfuzz":
        # --hc 404 oculta los 404; --ss desactiva validación TLS si aplica.
        tls_wfuzz = " --ss" if is_https else ""
        return f"wfuzz -w {q_wl} --hc 404 -u {fuzz_url}{tls_wfuzz}", tool
    if tool == "gobuster":
        return f"gobuster dir -u {q_url} -w {q_wl} -t 40 -q{tls}", tool
    if tool == "feroxbuster":
        return f"feroxbuster -u {q_url} -w {q_wl} -q --no-state{tls}", tool
    if tool == "ffuf":
        return (
            f"ffuf -u {fuzz_url} -w {q_wl} "
            f"-mc 200,204,301,302,307,401,403 -s{tls}",
            tool,
        )
    if tool == "dirb":
        return f"dirb {q_url} {q_wl} -S -r", tool
    return f"dirsearch -u {q_url} -w {q_wl} --format=plain -q", tool


def _fallback_path_probe(ip: str, port: int, base_url: str, label: str, s: dict) -> list[dict]:
    """Sondeo HTTP en Python puro por si no hay herramientas de directorios."""
    paths = list(FALLBACK_PATHS)
    wordlist = _resolve_wordlist()
    if wordlist:
        try:
            with open(wordlist, "r", errors="replace") as fh:
                extra = []
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        extra.append(line)
                    if len(extra) >= 300:
                        break
            for p in extra:
                if p not in paths:
                    paths.append(p)
        except OSError:
            pass

    def probe(path: str):
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        status, _headers, body, err = _http_get(url, timeout=8, limit=20000)
        if err is None and status and status not in (404, 429):
            return {"path": path, "status": status, "length": len(body), "url": url}
        return None

    hits = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = [pool.submit(probe, p) for p in paths]
        for fut in as_completed(futures):
            item = fut.result()
            if item:
                hits.append(item)
    hits.sort(key=lambda h: (h["status"], h["path"]))
    raw = "\n".join(
        f"/{h['path'].lstrip('/')}  [{h['status']}]  {h['length']} bytes" for h in hits
    ) or "(sin rutas encontradas en el sondeo fallback)"
    st.save_raw(ip, f"paths_fallback_{port}.txt", raw)
    st.log_command(s, label, f"python3 urllib path probe ({len(paths)} rutas)", 0)
    if hits:
        st.add_finding(
            s, label,
            f"Descubiertas {len(hits)} rutas/ficheros en {base_url} (sondeo Python fallback)",
            detail="\n".join(f"/{h['path'].lstrip('/')} [{h['status']}] {h['length']}b" for h in hits[:60]),
        )
    else:
        st.add_finding(s, label, f"Sondeo Python de {len(paths)} rutas en {base_url}: sin resultados distintos de 404")
    return hits


def _enum_directories(ip: str, port: int, base_url: str, label: str, s: dict, is_https: bool) -> None:
    wordlist = _resolve_wordlist()
    tool, tool_warning = _resolve_dir_tool()
    if tool_warning:
        st.add_finding(s, label, tool_warning, severity="low")

    if tool is None:
        st.add_finding(
            s, label,
            "No hay wfuzz/gobuster/feroxbuster/ffuf/dirb/dirsearch instalados; "
            "se usa sondeo HTTP en Python con lista de rutas comunes",
            severity="low",
        )
        _fallback_path_probe(ip, port, base_url, label, s)
        return

    if not wordlist:
        st.add_finding(
            s, label,
            f"'{tool}' disponible pero no se encontró wordlist (define HOPRECON_WORDLIST); "
            "se usa sondeo HTTP en Python con lista de rutas comunes",
            severity="low",
        )
        _fallback_path_probe(ip, port, base_url, label, s)
        return

    cmd, parser_key = _dir_tool_command(tool, base_url, wordlist, is_https)
    print(f"[enum] {tool} ({wordlist})...")
    res = run_command(cmd, timeout=300)
    st.save_raw(ip, f"{tool}_{port}.txt", res.stdout + res.stderr)
    st.log_command(s, label, cmd, res.returncode)
    hits = _parse_dir_hits(parser_key, res.stdout)

    if res.returncode != 0 and not hits:
        detail = (res.stderr or res.stdout).strip()[:500]
        st.add_finding(
            s, label,
            f"'{tool}' falló (rc={res.returncode}) en {base_url}; "
            "se ejecuta sondeo HTTP en Python como respaldo",
            detail=detail,
            severity="low",
        )
        _fallback_path_probe(ip, port, base_url, label, s)
        return

    if hits:
        st.add_finding(
            s, label,
            f"{tool} {base_url}: {len(hits)} rutas encontradas",
            detail="\n".join(hits[:60]),
        )
    else:
        st.add_finding(s, label, f"{tool} {base_url}: sin rutas encontradas")


def _title_of(body: str) -> str:
    return _extract_title(body or "")


def _enum_vhosts(ip: str, port: int, base_url: str, label: str, s: dict, baseline, hostnames: list[str]) -> None:
    if baseline is None:
        return

    base_status, _base_headers, base_body, _err = baseline
    base_len = len(base_body or "")
    base_title = _title_of(base_body)

    domains = [h for h in hostnames if "." in h and h not in COMMON_DOMAINS]
    candidates = list(VHOST_NAMES)
    for n in VHOST_NAMES:
        for d in domains[:2]:
            candidates.append(f"{n}.{d}")
    candidates = list(dict.fromkeys(candidates))

    def probe(name: str):
        status, headers, body, err = _http_get(
            base_url, headers={"Host": name}, timeout=8, limit=50000
        )
        if err is not None:
            return None
        # Comparamos status, título y tamaño con tolerancia para no marcar
        # falsos positivos por contenido dinámico pequeño.
        if (
            status != base_status
            or _title_of(body) != base_title
            or abs(len(body or "") - base_len) > 32
        ):
            return {
                "host": name,
                "status": status,
                "length": len(body or ""),
                "title": _title_of(body),
            }
        return None

    found = []
    with ThreadPoolExecutor(max_workers=15) as pool:
        futures = [pool.submit(probe, name) for name in candidates]
        for fut in as_completed(futures):
            item = fut.result()
            if item:
                found.append(item)
    found.sort(key=lambda h: h["host"])

    raw_lines = [f"Host: {h['host']} -> HTTP {h['status']} ({h['length']}b) {h['title']}" for h in found]
    st.save_raw(
        ip,
        f"vhosts_{port}.txt",
        f"Probados {len(candidates)} nombres contra {base_url}\n" + ("\n".join(raw_lines) or "(sin vhosts distintos)"),
    )
    st.log_command(s, label, f"python3 urllib vhost/Host scan ({len(candidates)} nombres)", 0)
    if found:
        st.add_finding(
            s, label,
            f"Posibles vhosts/subdominios en {base_url} ({len(found)}): {', '.join(h['host'] for h in found[:10])}",
            detail="\n".join(raw_lines[:40]),
        )
    else:
        st.add_finding(
            s, label,
            f"Vhost scan en {base_url}: {len(candidates)} nombres probados sin diferencias con la respuesta base",
        )

    # Si se descubrió algún dominio, intentar resolver subdominios por DNS.
    if domains:
        resolved = []
        for name in VHOST_NAMES[:30]:
            fqdn = f"{name}.{domains[0]}"
            try:
                ip_res = socket.gethostbyname(fqdn)
                resolved.append(f"{fqdn} -> {ip_res}")
            except OSError:
                continue
        if resolved:
            st.add_finding(
                s, label,
                f"Subdominios DNS resueltos para {domains[0]}: {len(resolved)}",
                detail="\n".join(resolved[:30]),
            )


def enum_http(ip: str, port: int, s: dict, https: bool = False) -> None:
    scheme = "https" if https else "http"
    base_url = f"{scheme}://{ip}:{port}"
    label = f"enum_{'https' if https else 'http'}:{port}"

    # 1) Home, cabeceras y contenido básico (siempre, sin depender de tools).
    status, headers, body, err = _http_get(base_url, timeout=15)
    header_txt = "\n".join(f"{k}: {v}" for k, v in headers.items())
    st.save_raw(
        ip,
        f"http_home_{port}.txt",
        f"URL: {base_url}\nERROR: {err or ''}\nSTATUS: {status}\n\nHEADERS:\n{header_txt}\n\nBODY:\n{body[:150000]}",
    )
    st.log_command(s, label, f"GET {base_url} (urllib)", 0 if err is None else 1)

    baseline = None
    hostnames: list[str] = []
    if err is not None:
        st.add_finding(
            s, label,
            f"No se pudo obtener {base_url}: {err}",
            severity="medium",
        )
    else:
        baseline = (status, headers, body, err)
        title = _extract_title(body)
        server = _header(headers, "Server")
        hostnames = _extract_hostnames(body, headers, ip)
        summary = f"HTTP {base_url} -> {status}"
        if title:
            summary += f" | título: {title}"
        if server:
            summary += f" | server: {server}"
        summary += f" | {len(body)} bytes"
        detail_parts = [f"Location: {_header(headers, 'Location')}" if _header(headers, "Location") else ""]
        if hostnames:
            detail_parts.append("Hostnames/enlaces detectados: " + ", ".join(hostnames))
        st.add_finding(s, label, summary, detail="\n".join(p for p in detail_parts if p))

    # 2) whatweb y nikto si existen.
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
        nikto = f"nikto -h {quote(base_url)} -maxtime 180"
        res = run_command(nikto, timeout=220)
        st.save_raw(ip, f"nikto_{port}.txt", res.stdout + res.stderr)
        st.log_command(s, label, nikto, res.returncode)
        if res.stdout.strip():
            st.add_finding(s, label, f"nikto {base_url}: revisa raw/nikto_{port}.txt")
    else:
        _note_missing(s, label, "nikto", "el escaneo de vulnerabilidades web básicas")

    # 3) Directorios/ficheros (con fallback si no hay herramienta).
    _enum_directories(ip, port, base_url, label, s, is_https=https)

    # 4) Vhosts/subdominios por Host header.
    _enum_vhosts(ip, port, base_url, label, s, baseline, hostnames)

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

    print(f"[enum] hecho. Estado actualizado en targets/{ip}/state.json")
    return s


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument("--service", help="enumerar solo este servicio (http, https, smb, ftp...)")
    parser.add_argument("--port", type=int, help="enumerar solo este puerto")
    parser.add_argument("--force", action="store_true", help="repite la enumeración aunque ya estuviera marcada como hecha")
    args = parser.parse_args()
    run(args.ip, args.service, args.port, force=args.force)
