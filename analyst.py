#!/usr/bin/env python3
"""
El "analista": le pasa el state.json de la máquina a tu Ollama local y le
pide que, como analista de pentest, diga qué fase tocaría a continuación
y por qué. No ejecuta nada por sí mismo ni genera exploits: devuelve texto
+ una recomendación estructurada que el orchestrator usa para decidir el
siguiente comando a lanzar (o para preguntarte a ti si no está claro).

Uso directo:
    python3 analyst.py 10.10.11.x
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib import state as st
from lib.ollama_client import ask

VALID_NEXT = {
    "recon_fast", "recon_full",
    "enum_http", "enum_https", "enum_smb", "enum_ad", "enum_ftp", "enum_generic",
    "exploit_search", "report", "manual_review",
}

PROMPT_TEMPLATE = """Eres un analista de seguridad ofensiva ayudando a priorizar las \
siguientes fases de un pentest/CTF (HackTheBox, TryHackMe, bug bounty) contra \
una máquina que ya está autorizada para pruebas por el propio laboratorio. Tu \
trabajo es SOLO de orquestación y priorización: decir qué fase de \
reconocimiento/enumeración tocaría lanzar ahora y por qué, en base a lo ya \
descubierto. No generes payloads, shellcode ni código de explotación; si crees \
que hay una vía de explotación clara, nómbrala por su nombre público (CVE, \
nombre del exploit conocido, módulo de metasploit) para que el operador lo \
busque o lo lance él mismo con sus herramientas (searchsploit/metasploit), no \
desarrolles el exploit.

Metodología y prioridad que debes respetar:
  1. Reconocimiento de puertos/servicios (recon_fast / recon_full).
  2. Enumeración de cada servicio, y especialmente del web: contenido de la \
home, directorios/ficheros (gobuster/ffuf/dirb/fallback), vhosts/subdominios \
y tecnologías (enum_http / enum_https). Es un error recomendar exploit_search \
si queda algún servicio HTTP/HTTPS sin enum_http/enum_https hecho o si la \
enumeración web falló por falta de herramientas: en ese caso recomienda \
enum_http/enum_https.
  3. Si hay indicadores de Active Directory (puertos LDAP 389/636, Kerberos \
88, SMB/dominio Windows, Global Catalog 3268/3269), asegúrate de que se haya \
ejecutado enum_ad (LDAP RootDSE, usuarios/grupos/equipos anónimos, SMB/RPC, \
AS-REP roasting) antes de pasar a exploit_search.
  4. Solo después de enumerar busca candidatos públicos de exploits/CVEs \
(exploit_search) para las versiones detectadas.
  5. Después, report o manual_review para que el operador decida la \
explotación manual.

Cómo analizar el web (esto es importante y suele quedarse corto):
  - Mira las rutas de `web_paths` con su código HTTP y tamaño. Un 301/302 en \
una ruta sin extensión suele ser un DIRECTORIO: hay que recursar dentro \
(ej. /panel/, /uploads/, /api/), no darlo por terminado.
  - Un 403 puede ocultar un directorio o un panel; propone probar rutas hijas, \
otros métodos (OPTIONS/POST), extensiones o vhosts alternativos.
  - Un 401 pide autenticación: propone probar credenciales por defecto, \
formularios de login y fuzzing de usuarios.
  - Si solo aparecen /css, /js, /images, etc., es probable que sea un frontend \
estático: propone vhosts/subdominios, fuzzing de API (/api/, /v1/, /graphql), \
parámetros GET/POST y una wordlist más específica.
  - Si hay un CMS o título identificable (WordPress, Joomla, "HackIT", etc.), \
propón enumerarlo con sus herramientas (wpscan, droopescan, nuclei) antes de \
buscar exploits genéricos.
  - Si el vhost scan no encontró nada, no lo repitas igual: propón otro \
dominio base, otra wordlist o fuzzing por SNI/Host con nombres concretos.

Estado actual de la máquina (JSON, resumido para no saturar el contexto):
{state_json}

Responde EXCLUSIVAMENTE con este formato, sin texto extra antes o después. \
Sé concreto y práctico; nada de relleno:

ANALISIS: <5-10 frases explicando qué llama la atención, qué está bien \
enumerado, qué huecos quedan y por qué eliges la siguiente fase>
HALLAZGOS_CLAVE:
- <hallazgo 1, con puerto/ruta/versión>
- <hallazgo 2>
WEB_Y_FUZZING:
- <qué rutas/vhosts mirar, qué código HTTP tienen y qué harías con cada una>
- <qué wordlist, extensión, parámetro o técnica de fuzzing propones>
SIGUIENTE_FASE: <una de: recon_fast, recon_full, enum_http, enum_https, enum_smb, enum_ad, enum_ftp, enum_generic, exploit_search, report, manual_review>
DETALLE: <puerto/servicio/vhost/ruta concreta sobre la que actuar, o CVE/exploit a buscar, en una línea>
COMANDOS_SUGERIDOS:
- <comando 1 que el operador podría lanzar, sin ejecutarlo>
- <comando 2>
RIESGOS_O_BLOQUEOS:
- <herramienta que falta, timeout, posible bloqueo/WAF, credencial necesaria, etc.>
"""


def _truncate(value, limit: int = 500) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _web_summary(web_paths: list[dict]) -> dict:
    """Resumen compacto por puerto para que el LLM no tenga que contar a mano."""
    by_port: dict[str, dict] = {}
    for p in web_paths:
        port = str(p.get("port", "?"))
        entry = by_port.setdefault(
            port,
            {"total": 0, "status": {}, "directories": [], "interesting": []},
        )
        entry["total"] += 1
        status = p.get("status")
        entry["status"][str(status)] = entry["status"].get(str(status), 0) + 1
        path = str(p.get("path", "") or "")
        last = path.rstrip("/").rsplit("/", 1)[-1]
        if (
            status in (301, 302, 307, 308)
            and path
            and path != "/"
            and last
            and "." not in last
        ):
            entry["directories"].append(path)
        if status in (200, 204, 401, 403) or (
            status in (301, 302) and path.lower().rsplit("/", 1)[-1] not in ("", "index.html")
        ):
            entry["interesting"].append(f"{path} [{status}]")
    for entry in by_port.values():
        entry["directories"] = entry["directories"][:20]
        entry["interesting"] = entry["interesting"][:30]
    return by_port


def _compact_state(state: dict) -> dict:
    """Reduce el estado para que el prompt no sea gigante ni tarde una eternidad."""
    findings = state.get("findings", [])
    history = state.get("history", [])
    web_paths = state.get("web_paths", [])
    ad = dict(state.get("ad", {}) or {})
    for key in ("users", "groups", "computers", "shares", "asrep_users", "sources", "notes"):
        items = ad.get(key)
        if isinstance(items, list) and len(items) > 50:
            ad[key] = items[:50] + [f"... (+{len(items) - 50} más)"]
    return {
        "ip": state.get("ip"),
        "os": state.get("os", {}),
        "ports": state.get("ports", []),
        "services_done": state.get("services_done", []),
        "ad": ad,
        "findings": [
            {
                "phase": f.get("phase"),
                "severity": f.get("severity"),
                "summary": _truncate(f.get("summary"), 400),
                "detail": _truncate(f.get("detail"), 900),
            }
            for f in findings[-80:]
        ],
        "vhosts": state.get("vhosts", [])[-40:],
        "web_paths": web_paths[-120:],
        "web_summary": _web_summary(web_paths),
        "credentials": state.get("credentials", [])[-20:],
        "exploit_candidates": state.get("exploit_candidates", [])[-20:],
        "history": [
            {"phase": h.get("phase"), "returncode": h.get("returncode"), "cmd": _truncate(h.get("cmd"), 300)}
            for h in history[-40:]
        ],
    }


def analyze(ip: str, model: str | None = None) -> dict:
    s = st.load(ip)
    prompt = PROMPT_TEMPLATE.format(
        state_json=json.dumps(_compact_state(s), indent=2, ensure_ascii=False)
    )

    kwargs = {"model": model} if model else {}
    raw = ask(prompt, **kwargs)

    if raw.startswith("[ollama_client]"):
        parsed = {
            "razonamiento": raw,
            "analisis": raw,
            "siguiente_fase": "manual_review",
            "detalle": "Ollama no disponible; revisa el estado a mano o levanta ollama serve",
            "hallazgos_clave": [],
            "web_fuzzing": [],
            "comandos_sugeridos": [],
            "riesgos": [],
        }
    else:
        parsed = _parse(raw)
    s["analyst_log"].append({"raw_response": raw, "parsed": parsed})
    st.save(ip, s)

    print("----- ANALISTA -----")
    print(raw)
    print("---------------------")
    return parsed


# Etiquetas que aceptamos en la respuesta del LLM. Se normalizan a mayúsculas
# y con "_" para tolerar "WEB Y FUZZING", "web-y-fuzzing", etc.
_KNOWN_LABELS = {
    "ANALISIS",
    "RAZONAMIENTO",
    "HALLAZGOS_CLAVE",
    "WEB_Y_FUZZING",
    "SIGUIENTE_FASE",
    "DETALLE",
    "COMANDOS_SUGERIDOS",
    "RIESGOS_O_BLOQUEOS",
}


def _sections(raw: str) -> dict[str, str]:
    """Divide la respuesta en secciones por etiqueta EN MAYÚSCULAS:."""
    sections: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    label_re = re.compile(
        r"^\s*[-*#>\s]*([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑ0-9 _\-]{2,})[-*_]*\s*:\s*(.*)$"
    )
    for line in (raw or "").splitlines():
        m = label_re.match(line)
        key = ""
        if m:
            key = re.sub(r"[\s\-]+", "_", m.group(1).strip().upper())
        if m and key in _KNOWN_LABELS:
            if current:
                sections[current] = "\n".join(buf).strip()
            current = key
            # Tolera etiquetas en negrita tipo "**ANALISIS:** texto".
            rest = re.sub(r"^[\s*_`]+", "", m.group(2)).strip()
            buf = [rest] if rest else []
        elif current:
            buf.append(line)
    if current:
        sections[current] = "\n".join(buf).strip()
    return sections


def _bullets(text: str) -> list[str]:
    items: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # Líneas que solo son markdown (** o ---) no son contenido.
        if re.fullmatch(r"[*_`\-\s]+", line):
            continue
        line = re.sub(r"^[-*•]\s*", "", line)
        line = re.sub(r"^\d+[.)]\s*", "", line)
        line = line.strip()
        if line:
            items.append(line)
    return items


def _parse(raw: str) -> dict:
    sections = _sections(raw)

    analisis = sections.get("ANALISIS") or sections.get("RAZONAMIENTO") or ""
    siguiente = sections.get("SIGUIENTE_FASE", "")
    detalle = sections.get("DETALLE", "")

    # Fallback por si el modelo no respeta las secciones multilínea.
    if not analisis:
        analisis = _field(raw, "ANALISIS") or _field(raw, "RAZONAMIENTO")
    if not siguiente:
        siguiente = _field(raw, "SIGUIENTE_FASE")
    if not detalle:
        detalle = _field(raw, "DETALLE")

    siguiente_norm = _normalize_phase(siguiente)

    return {
        "razonamiento": analisis,
        "analisis": analisis,
        "siguiente_fase": siguiente_norm,
        "detalle": detalle,
        "hallazgos_clave": _bullets(sections.get("HALLAZGOS_CLAVE", "")),
        "web_fuzzing": _bullets(sections.get("WEB_Y_FUZZING", "")),
        "comandos_sugeridos": _bullets(sections.get("COMANDOS_SUGERIDOS", "")),
        "riesgos": _bullets(sections.get("RIESGOS_O_BLOQUEOS", "")),
    }


def _normalize_phase(value: str) -> str:
    text = (value or "").strip().lower().strip("`*_ ")
    for phase in VALID_NEXT:
        if re.search(rf"\b{re.escape(phase)}\b", text):
            return phase
    return "manual_review"


def _field(raw: str, name: str) -> str:
    # Tolera markdown, mayúsculas/minúsculas y espacios antes del nombre.
    m = re.search(rf"^\s*[-*#>\s]*{name}\s*:\s*(.*)$", raw or "", re.I | re.M)
    if not m:
        m = re.search(rf"{name}\s*:\s*(.*)", raw or "", re.I)
    if not m:
        return ""
    return m.group(1).strip().strip("`*_ ").strip()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Pregunta al analista LLM por la siguiente fase")
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument("model", nargs="?", default=None, help="modelo de Ollama (forma antigua, opcional)")
    parser.add_argument("--model", dest="model_opt", default=None, help="modelo de Ollama a usar")
    args = parser.parse_args()
    analyze(args.ip, args.model_opt or args.model)
