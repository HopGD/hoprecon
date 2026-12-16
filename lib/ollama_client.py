"""
Cliente mínimo para Ollama.

Si lanzas HopRecon dentro del contenedor, `localhost` es el propio
contenedor, no tu host. Para apuntar a un Ollama que corre fuera del
contenedor configura la URL con HOPRECON_OLLAMA_URL (o OLLAMA_HOST), por
ejemplo:

    export HOPRECON_OLLAMA_URL=http://172.17.0.1:11434/api/generate
    # o si el contenedor comparte red con el host:
    export HOPRECON_OLLAMA_URL=http://127.0.0.1:11434/api/generate

Por defecto usa http://localhost:11434/api/generate.

Acuérdate de levantar Ollama antes de llamar al analista:
    ollama serve &          (o el servicio systemd si lo tienes así)
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_MODEL = "richardyoung/qwen4-35b-a3b-rebel-think-uncensored:Q3_K_S"


def ollama_url() -> str:
    explicit = os.environ.get("HOPRECON_OLLAMA_URL", "").strip()
    if explicit:
        return explicit
    host = os.environ.get("OLLAMA_HOST", "").strip()
    if host:
        if not host.startswith(("http://", "https://")):
            host = "http://" + host
        host = host.rstrip("/")
        if host.endswith("/api/generate"):
            return host
        return host + "/api/generate"
    return "http://localhost:11434/api/generate"


def ask(prompt: str, model: str = DEFAULT_MODEL, timeout: int = 120) -> str:
    url = ollama_url()
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2},
    }).encode()

    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
            return data.get("response", "").strip()
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return (
            f"[ollama_client] no se pudo contactar con Ollama en {url}: {e}\n"
            f"¿Está levantado y es accesible desde este entorno? -> ollama serve\n"
            f"Si el contenedor no comparte red con el host, exporta "
            f"HOPRECON_OLLAMA_URL=http://<ip-del-host>:11434/api/generate"
        )
