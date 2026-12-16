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
    "enum_http", "enum_https", "enum_smb", "enum_ftp", "enum_generic",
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
  3. Solo después de enumerar busca candidatos públicos de exploits/CVEs \
(exploit_search) para las versiones detectadas.
  4. Después, report o manual_review para que el operador decida la \
explotación manual.

Si en los hallazgos ves herramientas no disponibles o salidas vacías/erróneas \
(rc 127, timeouts), no des por buena la enumeración: prioriza completarla o \
pasar a manual_review.

Estado actual de la máquina (JSON):
{state_json}

Responde EXCLUSIVAMENTE en este formato, sin texto extra antes o después:

RAZONAMIENTO: <2-4 frases explicando qué llama la atención del estado actual>
SIGUIENTE_FASE: <una de: recon_fast, recon_full, enum_http, enum_https, enum_smb, enum_ftp, enum_generic, exploit_search, report, manual_review>
DETALLE: <si aplica, puerto/servicio concreto sobre el que actuar, o nombre de CVE/exploit conocido a buscar, en una línea>
"""


def analyze(ip: str, model: str | None = None) -> dict:
    s = st.load(ip)
    prompt = PROMPT_TEMPLATE.format(state_json=json.dumps(s, indent=2, ensure_ascii=False))

    kwargs = {"model": model} if model else {}
    raw = ask(prompt, **kwargs)

    if raw.startswith("[ollama_client]"):
        print(raw, file=sys.stderr)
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

    siguiente_norm = (siguiente or "").strip().lower()
    if siguiente_norm not in VALID_NEXT:
        siguiente_norm = "manual_review"

    return {
        "razonamiento": razonamiento,
        "siguiente_fase": siguiente_norm,
        "detalle": detalle,
    }


def _field(raw: str, name: str) -> str:
    m = re.search(rf"{name}:\s*(.*)", raw)
    return m.group(1).strip() if m else ""


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Pregunta al analista LLM por la siguiente fase")
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument("model", nargs="?", default=None, help="modelo de Ollama (forma antigua, opcional)")
    parser.add_argument("--model", dest="model_opt", default=None, help="modelo de Ollama a usar")
    args = parser.parse_args()
    analyze(args.ip, args.model_opt or args.model)
