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
siguientes fases de un pentest/CTF (HackTheBox) contra una máquina que ya \
está autorizada para pruebas por el propio laboratorio. Tu trabajo es SOLO \
de orquestación y priorización: decir qué fase de reconocimiento/enumeración \
tocaría lanzar ahora y por qué, en base a lo ya descubierto. No generes \
payloads, shellcode ni código de explotación; si crees que hay una vía de \
explotación clara, nómbrala por su nombre público (CVE, nombre del exploit \
conocido, módulo de metasploit) para que el operador lo busque o lo lance \
él mismo con sus herramientas (searchsploit/metasploit), no desarrolles el \
exploit.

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

Si en los hallazgos ves herramientas no disponibles o salidas vacías/erróneas \
(rc 127, timeouts), no des por buena la enumeración: prioriza completarla o \
pasar a manual_review. Si hay vhosts/subdominios o rutas web interesantes, \
tenlos en cuenta para decidir si falta enumerar algún vhost concreto.

Estado actual de la máquina (JSON, resumido para no saturar el contexto):
{state_json}

Responde EXCLUSIVAMENTE en este formato, sin texto extra antes o después:

RAZONAMIENTO: <2-4 frases explicando qué llama la atención del estado actual>
SIGUIENTE_FASE: <una de: recon_fast, recon_full, enum_http, enum_https, enum_smb, enum_ad, enum_ftp, enum_generic, exploit_search, report, manual_review>
DETALLE: <si aplica, puerto/servicio/vhost concreto sobre el que actuar, o nombre de CVE/exploit conocido a buscar, en una línea>
"""


def _truncate(value, limit: int = 500) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _compact_state(state: dict) -> dict:
    """Reduce el estado para que el prompt no sea gigante ni tarde una eternidad."""
    findings = state.get("findings", [])
    history = state.get("history", [])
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
                "summary": _truncate(f.get("summary"), 300),
                "detail": _truncate(f.get("detail"), 600),
            }
            for f in findings[-60:]
        ],
        "vhosts": state.get("vhosts", [])[-40:],
        "web_paths": state.get("web_paths", [])[-80:],
        "credentials": state.get("credentials", [])[-20:],
        "exploit_candidates": state.get("exploit_candidates", [])[-20:],
        "history": [
            {"phase": h.get("phase"), "returncode": h.get("returncode"), "cmd": _truncate(h.get("cmd"), 250)}
            for h in history[-30:]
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
            "siguiente_fase": "manual_review",
            "detalle": "Ollama no disponible; revisa el estado a mano o levanta ollama serve",
        }
    else:
        parsed = _parse(raw)
    s["analyst_log"].append({"raw_response": raw, "parsed": parsed})
    st.save(ip, s)

    print("----- ANALISTA -----")
    print(raw)
    print("---------------------")
    return parsed


def _parse(raw: str) -> dict:
    razonamiento = _field(raw, "RAZONAMIENTO")
    siguiente = _field(raw, "SIGUIENTE_FASE")
    detalle = _field(raw, "DETALLE")

    siguiente_norm = _normalize_phase(siguiente)

    return {
        "razonamiento": razonamiento,
        "siguiente_fase": siguiente_norm,
        "detalle": detalle,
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
