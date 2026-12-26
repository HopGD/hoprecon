"""
Ejecución de comandos en el entorno actual (host o contenedor).

HopRecon no lanza Docker ni hace `docker exec`: las herramientas se ejecutan
directamente en el mismo entorno desde el que lanzas el script.
Si estás dentro del contenedor Kali, usa las herramientas del contenedor; si
estás en tu host con las herramientas instaladas, usa las del host.

Nota: usamos `bash -c` (no `-lc`) a propósito. Un shell de login carga
/etc/profile y en Kali imprime el banner/MOTD en stdout, lo que contaminaría
la salida cruda de todas las herramientas.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class CmdResult:
    cmd: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _decode(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)


def tool_available(name: str) -> bool:
    """True si el ejecutable está en el PATH del entorno actual."""
    return shutil.which(name) is not None


def run_command(command: str, timeout: int | None = None, env: dict | None = None) -> CmdResult:
    """
    Ejecuta `command` (una línea de shell) en el entorno actual usando
    bash -c para poder usar pipes, redirecciones y herestrings tal cual.

    `env`, si se pasa, se fusiona sobre el entorno actual (no lo reemplaza).
    Está pensado para pasar secretos (ej. SSHPASS, PASSWD de smbclient) sin
    que aparezcan en la línea de comando ni en `ps aux`: la propia cadena
    `command` nunca debería llevar la contraseña incrustada si vas a
    pasarla por aquí.
    """
    run_env = None
    if env:
        run_env = dict(os.environ)
        run_env.update(env)
    try:
        proc = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=run_env,
        )
        return CmdResult(command, proc.returncode, proc.stdout, proc.stderr)
    except subprocess.TimeoutExpired as e:
        partial_err = _decode(e.stderr).strip()
        msg = f"TIMEOUT tras {timeout}s"
        if partial_err:
            msg = f"{partial_err}\n{msg}"
        return CmdResult(command, -1, _decode(e.stdout), msg)
    except OSError as e:
        return CmdResult(command, 127, "", str(e))


def run_streaming(command: str) -> int:
    """Igual que run_command pero mostrando la salida en vivo."""
    try:
        proc = subprocess.Popen(
            ["bash", "-c", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except OSError as e:
        print(f"[!] no se pudo ejecutar: {e}")
        return 127
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="")
    proc.wait()
    return proc.returncode


def find_first_file(candidates: list[str]) -> str | None:
    """Devuelve la primera ruta existente de `candidates`."""
    for c in candidates:
        if not c:
            continue
        p = os.path.expanduser(c)
        if os.path.exists(p):
            return p
    return None


def quote(arg: str) -> str:
    return shlex.quote(arg)
