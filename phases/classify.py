#!/usr/bin/env python3
"""
Fase de clasificación: mira todo lo acumulado en state.json y responde dos
preguntas de forma determinista (sin LLM, aunque el analista de Ollama
puede seguir usándose en paralelo para la parte narrativa):

  1. "¿Qué tipo de entorno tengo delante?" (environment["tags"]):
     windows_ad, windows, linux_generic, embedded_or_iot, web_app,
     cms_<nombre>, database_exposed, ftp_anonymous_leak, credential_leak...

  2. "¿Cuál es la rama del árbol con más valor ahora mismo?" (plan()):
     una lista ordenada de acciones (enum pendiente, probar accesos con
     credenciales ya encontradas, buscar exploits públicos, o parar para
     revisión manual), cada una con su razón.

Esto es lo que usa --auto para encadenar fases incluso SIN Ollama
(antes, sin LLM, --auto simplemente no encadenaba nada). El analista LLM
sigue estando para el razonamiento en texto libre y para nombrar
CVEs/exploits conocidos; este módulo es el "esqueleto" determinista que no
depende de que haya un modelo levantado.

No decide ni ejecuta explotación de vulnerabilidades: su acción de mayor
prioridad es "probar credenciales YA conocidas contra servicios YA vistos"
(phases/access.py), que es reutilización de credenciales, no explotación
de una CVE.

Uso directo:
    python3 phases/classify.py 10.10.11.x
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field

if sys.path and sys.path[0].replace("\\", "/").endswith("/phases"):
    _phases_dir = sys.path.pop(0)
    sys.path.insert(0, _phases_dir.rsplit("/", 1)[0])
else:
    _here = __file__.replace("\\", "/").rsplit("/", 1)[0]
    sys.path.insert(0, _here.rsplit("/", 1)[0])

from lib import state as st
from phases import access as access_phase

# Pistas de banner/findings que delatan un entorno embebido/IoT tipo
# router/AP (como Wifinetic): dropbear es un sshd típico de BusyBox/OpenWRT,
# y "OpenWrt"/"hostapd"/"wpa_supplicant" aparecen en banners o findings.
_EMBEDDED_HINTS = (
    "dropbear", "openwrt", "busybox", "hostapd", "wpa_supplicant", "uci",
    "lede-project", "mikrotik", "routeros",
)

_CMS_HINTS = {
    "wordpress": "cms_wordpress",
    "joomla": "cms_joomla",
    "drupal": "cms_drupal",
    "magento": "cms_magento",
}

_DB_SERVICES = {"mysql", "postgresql", "ms-sql-s", "mongodb", "redis", "oracle-tns"}


@dataclass
class PlanStep:
    action: str       # "enum_http", "enum_ad", "access_attempt", "exploit_search", "report", "manual_review"
    reason: str
    detail: str = ""

    def to_dict(self) -> dict:
        return {"action": self.action, "reason": self.reason, "detail": self.detail}


def _service_text(s: dict) -> str:
    """Todo lo que pueda delatar el tipo de entorno, en un único string."""
    chunks: list[str] = []
    for p in s.get("ports", []):
        chunks.append(str(p.get("service", "")))
        chunks.append(str(p.get("product", "")))
        chunks.append(str(p.get("version", "")))
        chunks.append(str(p.get("banner", "")))
    for f in s.get("findings", []):
        chunks.append(str(f.get("summary", "")))
    os_info = s.get("os", {}) or {}
    chunks.append(str(os_info.get("name", "")))
    chunks.extend(str(d) for d in os_info.get("details", []) or [])
    return " ".join(chunks).lower()


def classify(s: dict) -> dict:
    """Devuelve {"tags": [...], "primary": "...", "notes": [...]}."""
    tags: list[str] = []
    notes: list[str] = []
    text = _service_text(s)
    ports = s.get("ports", [])
    service_keys = {str(p.get("service", "")).lower() for p in ports}
    port_numbers = {p.get("port") for p in ports}

    ad = s.get("ad", {}) or {}
    os_name = str((s.get("os") or {}).get("name", "")).lower()

    if ad.get("detected"):
        tags.append("windows_ad")
    elif "windows" in os_name or 3389 in port_numbers:
        tags.append("windows")

    if any(h in text for h in _EMBEDDED_HINTS):
        tags.append("embedded_or_iot")
        notes.append(
            "Banners/hallazgos sugieren firmware embebido (router/AP). Un backup de "
            "configuración filtrado (FTP/SMB/HTTP) es el vector más probable: "
            "revisa loot/ en busca de ficheros de configuración con claves en claro."
        )

    if "linux" in os_name and "windows_ad" not in tags and "windows" not in tags:
        tags.append("linux_generic")

    if service_keys & {"http", "https", "http-proxy", "ssl/http"}:
        tags.append("web_app")
    for hint, tag in _CMS_HINTS.items():
        if hint in text:
            tags.append(tag)

    if service_keys & _DB_SERVICES or any(str(p.get("port")) in {"3306", "5432", "1433", "27017", "6379"} for p in ports):
        tags.append("database_exposed")

    for f in s.get("findings", []):
        if "login anónimo" in str(f.get("summary", "")).lower() and "ftp" in str(f.get("phase", "")).lower():
            tags.append("ftp_anonymous_leak")
            break

    if s.get("credentials"):
        tags.append("credential_leak")

    if not tags:
        tags.append("unclassified")

    # "primary": el tag más determinante para decidir la narrativa del report.
    priority_order = [
        "windows_ad", "embedded_or_iot", "windows",
        "cms_wordpress", "cms_joomla", "cms_drupal", "cms_magento",
        "database_exposed", "web_app", "linux_generic", "unclassified",
    ]
    primary = next((t for t in priority_order if t in tags), tags[0])

    return {"tags": sorted(set(tags)), "primary": primary, "notes": notes}


def _enum_label_for(service: str, port: int) -> str:
    key = service.lower()
    if key in ("https", "ssl/http", "https-alt"):
        return f"enum_https:{port}"
    if key in ("http", "http-proxy", "http-alt"):
        return f"enum_http:{port}"
    if key in ("smb", "microsoft-ds", "netbios-ssn"):
        return f"enum_smb:{port}"
    if key in ("ldap", "ldaps", "kerberos-sec", "kerberos"):
        return "enum_ad"
    if key == "ftp":
        return f"enum_ftp:{port}"
    return f"enum_generic:{port}"


def _pending_enum_steps(s: dict) -> list[PlanStep]:
    steps: list[PlanStep] = []
    done = set(s.get("services_done", []))
    for p in s.get("ports", []):
        port, service = p.get("port"), p.get("service", "")
        label = _enum_label_for(service, port)
        if label == "enum_ad":
            continue  # se gestiona aparte, una sola vez para todo el host
        if label not in done:
            steps.append(PlanStep(label.split(":")[0], f"puerto {port} ({service}) sin enumerar", label))

    ad_ports = {389, 636, 3268, 3269, 88, 464}
    port_numbers = {p.get("port") for p in s.get("ports", [])}
    ad_indicators = bool(port_numbers & ad_ports) or "windows_ad" in (s.get("environment", {}) or {}).get("tags", [])
    if ad_indicators and "enum_ad" not in done:
        steps.append(PlanStep("enum_ad", "indicadores de Active Directory presentes", "enum_ad"))
    return steps




def plan(s: dict) -> list[PlanStep]:
    steps: list[PlanStep] = []

    recon_done = {"recon_fast", "recon_full"} & set(s.get("services_done", []))
    if not recon_done:
        steps.append(PlanStep(
            "recon",
            "todavía no se ha ejecutado ningún reconocimiento inicial (nmap); "
            "sin puertos conocidos no se puede proponer nada más",
        ))
        return steps

    pending_enum = _pending_enum_steps(s)
    steps.extend(pending_enum)

    # Delegamos en phases/access.py (en vez de mantener aquí una segunda
    # lista de "qué servicios sirven para probar credenciales") para que
    # el plan nunca se desincronice de lo que esa fase realmente sabe
    # atacar (ssh/ftp/smb/http_basic), y para que, si aparecen
    # credenciales NUEVAS más tarde, se vuelva a proponer el paso aunque
    # ya hubiera habido intentos fallidos antes.
    if access_phase.has_pending_attempts(s):
        steps.append(PlanStep(
            "access_attempt",
            "hay credenciales con secreto conocido y servicios de autenticación "
            "abiertos sin probar todavía; reutilización de credenciales antes de buscar exploits",
            "phases/access.py",
        ))

    if not pending_enum:
        if not s.get("exploit_candidates"):
            steps.append(PlanStep("exploit_search", "enumeración completa, sin búsqueda de exploits todavía"))
        else:
            steps.append(PlanStep(
                "manual_review" if not _has_confirmed_access(s) else "report",
                "enumeración y búsqueda de exploits ya hechas" + (
                    "" if _has_confirmed_access(s) else "; sin acceso confirmado todavía"
                ),
            ))

    return steps


def _has_confirmed_access(s: dict) -> bool:
    return any(a.get("result") == "success" for a in s.get("access", []))


def run(ip: str) -> dict:
    s = st.load(ip)
    env = classify(s)
    s["environment"] = env
    st.save(ip, s)

    steps = plan(s)
    print(f"[classify] entorno: {env['primary']} (tags: {', '.join(env['tags'])})")
    for n in env["notes"]:
        print(f"[classify] nota: {n}")
    print("[classify] plan sugerido:")
    for step in steps:
        print(f"  - {step.action}: {step.reason}" + (f" [{step.detail}]" if step.detail else ""))
    return {"environment": env, "plan": [p.to_dict() for p in steps]}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Clasifica el entorno y propone el siguiente paso, sin LLM")
    parser.add_argument("ip", help="IP objetivo")
    args = parser.parse_args()
    run(args.ip)
