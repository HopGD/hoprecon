"""
Modo máscara: relanza HopRecon bajo proxychains para que las conexiones de
red salgan por la cadena de proxies configurada y no directamente desde tu IP.

Se activa con `--mask` / `--enmask` / `--anonymize` o con las variables
`HOPRECON_PROXY=1` / `HOPRECON_MASK=1`.

No incluye proxies: proxychains usa su configuración habitual
(`/etc/proxychains.conf`, `~/.proxychains/proxychains.conf` o la que indiques
con `HOPRECON_PROXYCHAINS_CONFIG`). Revisa que la cadena funcione antes de
lanzar un escaneo real.

El proceso completo se relanza una sola vez; así también quedan proxificadas
las peticiones HTTP que hace Python (urllib) y no solo las herramientas
externas. Ollama se consulta aparte, en un subproceso sin `LD_PRELOAD`, para
que el analista siga funcionando aunque el proxy no respete `localnet`.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ACTIVE_ENV = "HOPRECON_PROXY_ACTIVE"
REQUEST_ENVS = ("HOPRECON_PROXY", "HOPRECON_MASK")
CONFIG_ENV = "HOPRECON_PROXYCHAINS_CONFIG"


def _enabled(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on", "si", "sí")


def requested() -> bool:
    return any(_enabled(os.environ.get(name, "")) for name in REQUEST_ENVS)


def active() -> bool:
    return os.environ.get(ACTIVE_ENV, "").strip() == "1"


def proxychains_bin() -> str | None:
    """Prefiere proxychains4 (soporta -q/-f); si no, proxychains clásico."""
    return shutil.which("proxychains4") or shutil.which("proxychains")


def config_path() -> str | None:
    value = os.environ.get(CONFIG_ENV, "").strip()
    if not value:
        return None
    return os.path.expanduser(value)


def _is_v4(binary: str) -> bool:
    return "proxychains4" in Path(binary).name


def _home_with_config(config: str) -> str | None:
    """proxychains3 no acepta -f: le damos un HOME temporal con su config."""
    try:
        home = Path(tempfile.gettempdir()) / f"hoprecon-proxy-home-{os.getpid()}"
        target_dir = home / ".proxychains"
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(config, target_dir / "proxychains.conf")
        return str(home)
    except OSError:
        return None


def describe() -> str:
    binary = proxychains_bin() or "proxychains"
    cfg = config_path()
    if _is_v4(binary):
        return f"{binary} -q" + (f" -f {cfg}" if cfg else " (config por defecto)")
    return f"{binary} (proxychains3: config por defecto o ~/.proxychains/proxychains.conf)"


def maybe_reexec(script: str, argv: list[str]) -> None:
    """Si se pidió modo máscara, reemplaza el proceso actual por proxychains+script.

    Es un `exec`, no un subprocess: no se vuelve a este código. El proceso
    hijo hereda `HOPRECON_PROXY_ACTIVE=1` para que no se relance en bucle.
    """
    if active() or not requested():
        return
    # Con --help no tiene sentido exigir proxychains ni relanzar.
    if any(arg in ("-h", "--help") for arg in argv):
        return

    binary = proxychains_bin()
    if not binary:
        print(
            "[proxy] pediste modo máscara, pero no encuentro proxychains4 ni "
            "proxychains en PATH. Instálalo y configura la cadena antes de "
            "volver a lanzar HopRecon.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    cfg = config_path()
    if cfg and not os.path.isfile(cfg):
        print(
            f"[proxy] no existe el fichero de configuración de proxychains: {cfg}",
            file=sys.stderr,
        )
        raise SystemExit(2)

    env = os.environ.copy()
    env[ACTIVE_ENV] = "1"

    command: list[str] = [binary]
    if _is_v4(binary):
        command.append("-q")
        if cfg:
            command.extend(["-f", cfg])
    else:
        # proxychains3 (el wrapper /usr/bin/proxychains de Kali) no acepta
        # -q/-f. La librería busca ./proxychains.conf,
        # /etc/proxychains.conf y $HOME/.proxychains/proxychains.conf.
        if cfg:
            temp_home = _home_with_config(cfg)
            if temp_home:
                env["HOME"] = temp_home
                print(
                    "[proxy] proxychains3 no acepta -f; uso un HOME temporal "
                    f"con tu configuración: {cfg}",
                    file=sys.stderr,
                )
            else:
                print(
                    "[proxy] proxychains3 no acepta -f y no pude preparar un "
                    f"HOME temporal; usando su configuración habitual. Ignoro {cfg}.",
                    file=sys.stderr,
                )

    command.extend([sys.executable, str(Path(script).resolve()), *argv])
    print(f"[proxy] modo máscara activo: {describe()}", flush=True)
    print("[proxy] relanzando bajo proxychains...", flush=True)
    os.execvpe(binary, command, env)
