"""
Escáner de secretos/credenciales en texto y árboles de ficheros descargados
(backups de FTP/SMB anónimo, dumps web, etc.).

Esto es exactamente lo que en máquinas como "Wifinetic" de HTB se hace a
mano: bajar un backup de router, extraerlo y grepear `config/wireless`,
`etc/shadow`, etc. en busca de contraseñas. Este módulo automatiza ese
`grep` con patrones conocidos, para texto suelto (banners, páginas web) y
para árboles de directorios completos (lo que baja lib/loot.py).

Deliberadamente NO hace nada con los secretos que encuentra más que
reportarlos: no los prueba contra otros servicios (eso lo decide el
humano o una fase futura explícita de "reutilización de credenciales").
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field
from pathlib import Path

# Tamaño máximo de fichero que nos molestamos en leer como texto.
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
# Nº máximo de hallazgos que devolvemos por escaneo, para no inundar el report.
MAX_HITS = 300
# Nº máximo de caracteres de contexto guardados por hallazgo.
MAX_CONTEXT = 200


@dataclass
class SecretHit:
    pattern: str
    severity: str  # "critical" | "high" | "medium"
    source: str    # ruta/origen legible (ftp://.../archivo.txt:12, etc.)
    line_no: int
    context: str   # línea completa (recortada), con el secreto incluido
    value: str = ""  # el valor concreto capturado, si el patrón lo aísla

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "severity": self.severity,
            "source": self.source,
            "line": self.line_no,
            "context": self.context,
            "value": self.value,
        }


# (nombre, regex, severidad, grupo con el valor útil o None)
# Los patrones son deliberadamente permisivos: en un contexto de
# post-explotación/CTF preferimos falsos positivos a falsos negativos; el
# humano revisa el report.md antes de reutilizar nada.
_PATTERNS: list[tuple[str, re.Pattern, str, int | None]] = [
    (
        "private_key_header",
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
        "critical",
        None,
    ),
    (
        "aws_access_key_id",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "high",
        0,
    ),
    (
        "generic_api_key_assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)\b"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{12,})['\"]?"
        ),
        "high",
        2,
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "medium",
        0,
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "high",
        0,
    ),
    (
        "basic_auth_in_url",
        re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s/'\"@]+:[^\s/'\"@]+@[^\s'\"]+"),
        "high",
        0,
    ),
    (
        "db_connection_string",
        re.compile(
            r"(?i)\b(mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|mssql)://"
            r"[^\s'\"]+:[^\s'\"@]+@[^\s'\"]+"
        ),
        "high",
        0,
    ),
    (
        "htpasswd_line",
        re.compile(r"^[\w.\-]+:\$(?:apr1|2y|2a|2b|6|5|1)\$[^\s:]+"),
        "high",
        0,
    ),
    (
        "unix_shadow_hash",
        re.compile(r"^[\w.\-]+:\$(?:1|5|6|2a|2b|2y|y)\$[^\s:]+:\d*:"),
        "high",
        0,
    ),
    (
        # option key 'xxx' / option password 'xxx' (uci / OpenWRT style, p.ej. wifi WPA key)
        "openwrt_uci_secret",
        re.compile(
            r"(?i)option\s+(key|password|passwd)\s+'([^']{4,})'"
        ),
        "critical",
        2,
    ),
    (
        "generic_password_assignment",
        re.compile(
            r"(?i)\b(pass(?:word|wd)?|pwd|contraseñ?a|clave)\b"
            r"\s*[:=]\s*['\"]?([^\s'\"]{4,})['\"]?"
        ),
        "high",
        2,
    ),
    (
        "private_ssh_config_identityfile",
        re.compile(r"(?i)IdentityFile\s+(\S+)"),
        "medium",
        1,
    ),
]

_PRINTABLE = set(string.printable)


def _looks_binary(sample: bytes) -> bool:
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    text_chars = sum(1 for b in sample if chr(b) in _PRINTABLE)
    return (text_chars / len(sample)) < 0.85


def scan_text(text: str, source: str) -> list[SecretHit]:
    """Aplica todos los patrones línea a línea sobre `text`."""
    hits: list[SecretHit] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        for name, pattern, severity, group in _PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            value = ""
            if group is not None:
                try:
                    value = m.group(group) or ""
                except IndexError:
                    value = ""
            hits.append(
                SecretHit(
                    pattern=name,
                    severity=severity,
                    source=source,
                    line_no=line_no,
                    context=line.strip()[:MAX_CONTEXT],
                    value=value[:200],
                )
            )
            if len(hits) >= MAX_HITS:
                return hits
    return hits


def scan_file(path: Path, source_label: str | None = None) -> list[SecretHit]:
    """Escanea un fichero en disco si parece texto y no es demasiado grande."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size == 0 or size > MAX_FILE_BYTES:
        return []
    try:
        with path.open("rb") as fh:
            sample = fh.read(4096)
    except OSError:
        return []
    if _looks_binary(sample):
        return []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    label = source_label or str(path)
    return scan_text(text, label)


def scan_tree(root: Path, source_prefix: str = "") -> list[SecretHit]:
    """
    Escanea recursivamente todos los ficheros bajo `root` (ya descargados
    por lib/loot.py, incluyendo lo extraído de cualquier backup/archivo).
    """
    hits: list[SecretHit] = []
    if not root.exists():
        return hits
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        label = f"{source_prefix}{rel}" if source_prefix else str(rel)
        hits.extend(scan_file(path, label))
        if len(hits) >= MAX_HITS:
            break
    return hits


# Usuarios de sistema habituales en /etc/passwd que no nos interesan como
# "candidatos" para probar credenciales reutilizadas (no tienen login real).
_SYSTEM_USERNAMES = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "systemd-network", "systemd-resolve", "systemd-timesync",
    "messagebus", "sshd", "ftp", "network", "ntp", "dnsmasq", "logd",
    "ubus", "_apt", "avahi", "colord", "uuidd", "dhcpcd", "usbmux",
}

_PASSWD_LINE = re.compile(r"^([\w.\-]+):[x*]?:?(\d+):(\d+):")


def extract_candidate_usernames(text: str) -> list[str]:
    """
    Extrae nombres de usuario "con pinta de cuenta real" de un fichero
    estilo /etc/passwd (o /etc/shadow, que comparte el primer campo),
    descartando las cuentas de sistema habituales. `root` se excluye aquí
    a propósito: se prueba siempre por separado en la fase de acceso.
    """
    users: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PASSWD_LINE.match(line)
        if not m:
            continue
        name = m.group(1)
        if name in _SYSTEM_USERNAMES or name.startswith("_") or name.startswith("systemd-"):
            continue
        if name not in users:
            users.append(name)
    return users


def scan_tree_usernames(root: Path) -> list[str]:
    """Igual que scan_tree pero para nombres de usuario candidatos."""
    users: list[str] = []
    if not root.exists():
        return users
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size == 0 or size > MAX_FILE_BYTES:
            continue
        try:
            with path.open("rb") as fh:
                sample = fh.read(4096)
        except OSError:
            continue
        if _looks_binary(sample):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for u in extract_candidate_usernames(text):
            if u not in users:
                users.append(u)
    return users


def dedupe(hits: list[SecretHit]) -> list[SecretHit]:
    seen = set()
    out = []
    for h in hits:
        key = (h.pattern, h.source, h.line_no, h.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out
