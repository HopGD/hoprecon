"""
Estado por objetivo: cada IP/host tiene su carpeta en:

    <directorio-desde-el-que-lanzas-hoprecon>/targets/<objetivo>/

con:
  - state.json      -> estructura acumulada (puertos, servicios, hallazgos, log de fases)
  - raw/             -> salidas crudas de cada herramienta (por si quieres revisarlas)
  - report.md        -> informe final (lo escribe phases/report.py)

La carpeta `targets/` se crea en el directorio de trabajo actual (CWD), no en
la carpeta donde está instalado HopRecon. Así puedes tener el código en
/opt/hoprecon y lanzar `hoprecon 10.10.11.x` desde cualquier directorio sin
que todos los targets acaben mezclados en una única carpeta gigante.

Puedes cambiar la raíz con HOPRECON_TARGETS_DIR=/ruta/a/mis/targets.

Esto es deliberadamente un JSON plano en disco, no una base de datos: el
objetivo es que puedas abrir state.json a mano en cualquier momento y
entender qué sabe el framework de esa máquina.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def targets_root() -> Path:
    """Raíz de salida: HOPRECON_TARGETS_DIR o ./targets del CWD actual."""
    env = os.environ.get("HOPRECON_TARGETS_DIR", "").strip()
    if env:
        return Path(os.path.expanduser(env)).resolve()
    return Path.cwd() / "targets"


# Se mantiene por compatibilidad con código/imports antiguos. Lo importante
# es que target_dir() vuelve a calcular la raíz en cada llamada.
TARGETS_DIR = targets_root()


def safe_name(target: str) -> str:
    """Convierte un objetivo en un nombre de carpeta seguro.

    Acepta IPs, hostnames e incluso una URL y evita que un valor como
    `../../etc` o `foo/bar` se salga de targets/.
    """
    name = (target or "").strip()
    name = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", name)  # esquema http://
    name = name.split("/", 1)[0]                              # path
    # :puerto (solo IPv4/hostname; en IPv6 hay varios ':')
    if name.count(":") == 1:
        host, port = name.split(":", 1)
        if port.isdigit():
            name = host
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    name = name.strip(". ")
    if name in ("", ".", ".."):
        return "target"
    return name


def target_dir(target: str) -> Path:
    d = targets_root() / safe_name(target)
    (d / "raw").mkdir(parents=True, exist_ok=True)
    return d


def _state_path(target: str) -> Path:
    return target_dir(target) / "state.json"


def _default_ad() -> dict:
    return {
        "detected": False,
        "domain": "",
        "netbios_domain": "",
        "forest": "",
        "dc_hostname": "",
        "fqdn": "",
        "base_dn": "",
        "ldap_url": "",
        "ldap_anonymous": False,
        "smb_signing": "",
        "domain_sid": "",
        "users": [],
        "groups": [],
        "computers": [],
        "shares": [],
        "asrep_users": [],
        "sources": [],
        "notes": [],
    }


def _default_os() -> dict:
    return {
        "name": "",
        "source": "",
        "cpe": [],
        "details": [],
        "hostname": "",
        "domain": "",
    }


def _default_state(target: str) -> dict:
    return {
        "ip": target,
        "created_at": _now(),
        "updated_at": _now(),
        "ports": [],          # [{"port":80,"proto":"tcp","service":"http","product":"...","version":"..."}]
        "services_done": [],  # fases de enumeración ya ejecutadas, ej. ["recon_fast","recon_full","enum_http:80"]
        "findings": [],       # [{"phase":..., "summary":..., "detail":..., "severity":...}]
        "credentials": [],    # [{"service":..., "user":..., "secret":..., "source":...}]
        "candidate_usernames": [],  # usuarios "con pinta de cuenta real" vistos en ficheros descargados
        "exploit_candidates": [],  # sugerencias de searchsploit/msf, nunca exploit code
        "vhosts": [],         # vhosts/subdominios encontrados por Host header o DNS
        "web_paths": [],      # directorios/ficheros encontrados en cualquier vhost
        "os": _default_os(),  # sistema operativo inferido de nmap -sV/-sC (sin escaneo extra)
        "ad": _default_ad(),  # información de Active Directory (dominio, LDAP, SMB, AS-REP...)
        "environment": {"tags": [], "primary": "", "notes": []},  # clasificación determinista (phases/classify.py)
        "access": [],         # [{"service","port","user","secret_source","method","result","evidence","ts"}]
        "analyst_log": [],    # histórico de decisiones del analista (LLM)
        "history": [],        # log cronológico de comandos ejecutados
    }


def load(target: str) -> dict:
    path = _state_path(target)
    if path.exists():
        state = json.loads(path.read_text())
        # Compatibilidad con state.json antiguos.
        defaults = _default_state(target)
        for key, value in defaults.items():
            state.setdefault(key, value)
        if not isinstance(state.get("os"), dict):
            state["os"] = defaults["os"]
        else:
            for key, value in defaults["os"].items():
                state["os"].setdefault(key, value)
        if not isinstance(state.get("ad"), dict):
            state["ad"] = defaults["ad"]
        else:
            for key, value in defaults["ad"].items():
                state["ad"].setdefault(key, value)
        if not isinstance(state.get("environment"), dict):
            state["environment"] = defaults["environment"]
        else:
            for key, value in defaults["environment"].items():
                state["environment"].setdefault(key, value)
        return state
    return _default_state(target)


def save(target: str, state: dict) -> None:
    state["updated_at"] = _now()
    path = _state_path(target)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False))


def log_command(state: dict, phase: str, cmd: str, returncode: int) -> None:
    state["history"].append(
        {"ts": _now(), "phase": phase, "cmd": cmd, "returncode": returncode}
    )


def add_finding(state: dict, phase: str, summary: str, detail: str = "", severity: str = "info") -> None:
    state["findings"].append(
        {"ts": _now(), "phase": phase, "summary": summary, "detail": detail, "severity": severity}
    )


def mark_done(state: dict, label: str) -> None:
    if label not in state["services_done"]:
        state["services_done"].append(label)


def save_raw(target: str, name: str, content: str) -> Path:
    p = target_dir(target) / "raw" / name
    p.write_text(content)
    return p


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
