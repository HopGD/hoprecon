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

Detalles importantes para que no se quede colgado:
  - Ignora proxies HTTP/HTTPS del entorno (http_proxy, etc.). En Kali es
    habitual tener un proxy configurado y urllib lo usaría incluso para
    localhost, provocando timeouts.
  - Hace una comprobación rápida de /api/tags antes de generar: si Ollama no
    está accesible, falla en segundos con un mensaje claro.
  - Usa streaming (`stream: true`): la conexión recibe tokens mientras el
    modelo genera, así el timeout de socket no salta en generaciones largas.
  - Si el modelo pedido no existe, cae al primer modelo instalado (o al que
    coincida sin el tag) en vez de fallar.
  - Timeout configurable con HOPRECON_OLLAMA_TIMEOUT (segundos, por defecto
    900).

Acuérdate de levantar Ollama antes de llamar al analista:
    ollama serve &          (o el servicio systemd si lo tienes así)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

DIRECT_ENV = "HOPRECON_OLLAMA_DIRECT"

DEFAULT_MODEL = os.environ.get(
    "HOPRECON_OLLAMA_MODEL",
    "richardyoung/qwen4-35b-a3b-rebel-think-uncensored:Q3_K_S",
)
try:
    DEFAULT_TIMEOUT = int(os.environ.get("HOPRECON_OLLAMA_TIMEOUT", "900"))
except ValueError:
    DEFAULT_TIMEOUT = 900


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


def _api_base(url: str | None = None) -> str:
    url = (url or ollama_url()).rstrip("/")
    if url.endswith("/api/generate"):
        url = url[: -len("/api/generate")]
    return url


def _opener() -> urllib.request.OpenerDirector:
    """Opener sin proxies: localhost/HTB no deben pasar por http_proxy."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _timeout(timeout: int | float | None = None) -> float:
    if timeout is not None:
        return float(timeout)
    try:
        return float(os.environ.get("HOPRECON_OLLAMA_TIMEOUT", DEFAULT_TIMEOUT))
    except ValueError:
        return float(DEFAULT_TIMEOUT)


def _proxy_active() -> bool:
    """True si el proceso actual va bajo proxychains (salvo en el subproceso directo)."""
    if os.environ.get(DIRECT_ENV, "").strip() == "1":
        return False
    try:
        from lib import proxy
    except Exception:
        return False
    return proxy.active()


def _error(url: str, detail: object) -> str:
    return (
        f"[ollama_client] no se pudo contactar con Ollama en {url}: {detail}\n"
        f"¿Está levantado y es accesible desde este entorno? -> ollama serve\n"
        f"Si el contenedor no comparte red con el host, exporta "
        f"HOPRECON_OLLAMA_URL=http://<ip-del-host>:11434/api/generate\n"
        f"Si el modelo tarda mucho, sube HOPRECON_OLLAMA_TIMEOUT (segundos) "
        f"o usa --no-llm para saltar el analista."
    )


def list_models(timeout: float | None = None) -> list[str]:
    """Lista de modelos instalados. Devuelve [] si no se puede consultar."""
    req = urllib.request.Request(
        _api_base() + "/api/tags", headers={"Accept": "application/json"}
    )
    try:
        with _opener().open(req, timeout=_timeout(timeout)) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return []
    return [
        m.get("name", "")
        for m in data.get("models", [])
        if isinstance(m, dict) and m.get("name")
    ]


def check(timeout: float | None = None) -> tuple[bool, str]:
    """Comprueba rápido que Ollama responde. (ok, detalle_de_error)."""
    req = urllib.request.Request(
        _api_base() + "/api/tags", headers={"Accept": "application/json"}
    )
    try:
        with _opener().open(req, timeout=_timeout(timeout)) as resp:
            resp.read(65536)
        return True, ""
    except Exception as e:  # noqa: BLE001 - queremos cualquier fallo de red
        return False, str(e)


def _match_model(name: str, models: list[str]) -> str | None:
    if name in models:
        return name
    base = name.split(":", 1)[0]
    for m in models:
        if m.split(":", 1)[0] == base:
            return m
    return None


def _progress(message: str, newline: bool = False) -> None:
    if os.environ.get("HOPRECON_OLLAMA_PROGRESS", "1").strip() == "0":
        return
    print(message, end="\n" if newline else "", file=sys.stderr, flush=True)


def ask(prompt: str, model: str | None = None, timeout: int | float | None = None) -> str:
    # Bajo proxychains, la librería intercepta también localhost (según la
    # versión, `localnet` puede no bastar). Ollama se consulta en un
    # subproceso sin LD_PRELOAD para que el analista siga funcionando.
    if _proxy_active():
        return _ask_direct(prompt, model, timeout)
    return _ask_impl(prompt, model, timeout)


def _ask_direct(prompt: str, model: str | None, timeout: int | float | None) -> str:
    payload = json.dumps(
        {"prompt": prompt, "model": model, "timeout": timeout},
        ensure_ascii=False,
    )
    env = os.environ.copy()
    env.pop("LD_PRELOAD", None)
    env.pop("HOPRECON_PROXY_ACTIVE", None)
    env[DIRECT_ENV] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, os.path.abspath(__file__)],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=_timeout(timeout) + 60,
        )
    except Exception as e:  # noqa: BLE001
        return _error(ollama_url(), f"subproceso directo: {e}")
    if proc.returncode != 0:
        return _error(
            ollama_url(),
            f"subproceso directo rc={proc.returncode}: {proc.stderr.strip()[:500]}",
        )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return _error(
            ollama_url(),
            f"respuesta inválida del subproceso: {proc.stdout.strip()[:300]}",
        )
    if data.get("ok"):
        return data.get("response", "")
    detail = data.get("error") or data.get("response") or "error desconocido"
    if str(detail).startswith("[ollama_client]"):
        return str(detail)
    return _error(ollama_url(), detail)


def _ask_impl(prompt: str, model: str | None = None, timeout: int | float | None = None) -> str:
    url = ollama_url()
    model = model or DEFAULT_MODEL
    timeout = _timeout(timeout)

    # 1) Comprobación rápida: evita esperar 15 minutos si Ollama no está.
    ok, err = check(timeout=min(5.0, timeout))
    if not ok:
        return _error(url, err)

    # 2) Si el modelo no está instalado, usar uno disponible.
    models = list_models(timeout=min(5.0, timeout))
    if models:
        matched = _match_model(model, models)
        if matched is None:
            fallback = models[0]
            print(
                f"[ollama_client] modelo '{model}' no encontrado; uso '{fallback}'. "
                f"Disponibles: {', '.join(models[:10])}",
                file=sys.stderr,
            )
            model = fallback
        else:
            model = matched

    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": True,
            "options": {"temperature": 0.2},
        }
    ).encode()

    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )

    chunks: list[str] = []
    show_progress = (
        os.environ.get("HOPRECON_OLLAMA_PROGRESS", "1").strip() != "0"
        and sys.stderr.isatty()
    )
    if show_progress:
        _progress(f"[ollama] generando con {model}... ")

    try:
        with _opener().open(req, timeout=timeout) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("error"):
                    if show_progress:
                        _progress("", newline=True)
                    return _error(url, obj["error"])
                piece = obj.get("response") or ""
                if piece:
                    chunks.append(piece)
                    if show_progress and len(chunks) % 25 == 0:
                        _progress(".")
                if obj.get("done"):
                    break
    except urllib.error.HTTPError as e:
        if show_progress:
            _progress("", newline=True)
        try:
            detail = e.read().decode("utf-8", "replace")[:500]
        except Exception:
            detail = str(e)
        return _error(url, f"HTTP {e.code}: {detail}")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        if show_progress:
            _progress("", newline=True)
        return _error(url, e)

    if show_progress:
        _progress("", newline=True)

    text = "".join(chunks).strip()
    if not text:
        return _error(url, "respuesta vacía del modelo")
    return text


def _cli() -> None:
    """Subproceso directo: lee una petición JSON y devuelve la respuesta JSON."""
    try:
        req = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        req = {}
    response = ask(req.get("prompt", ""), req.get("model"), req.get("timeout"))
    ok = not response.startswith("[ollama_client]")
    print(json.dumps({"ok": ok, "response": response}, ensure_ascii=False))


if __name__ == "__main__":
    _cli()
