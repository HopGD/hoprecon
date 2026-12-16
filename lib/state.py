"""
Estado por objetivo: cada IP tiene su carpeta en targets/<ip>/ con:
  - state.json      -> estructura acumulada (puertos, servicios, hallazgos, log de fases)
  - raw/             -> salidas crudas de cada herramienta (por si quieres revisarlas)
  - report.md        -> informe final (lo escribe phases/report.py)

Esto es deliberadamente un JSON plano en disco, no una base de datos: el
objetivo es que puedas abrir state.json a mano en cualquier momento y
entender qué sabe el framework de esa máquina.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TARGETS_DIR = BASE_DIR / "targets"


def target_dir(ip: str) -> Path:
    d = TARGETS_DIR / ip
    (d / "raw").mkdir(parents=True, exist_ok=True)
    return d


def _state_path(ip: str) -> Path:
    return target_dir(ip) / "state.json"


def load(ip: str) -> dict:
    path = _state_path(ip)
    if path.exists():
        return json.loads(path.read_text())
    return {
        "ip": ip,
        "created_at": _now(),
        "updated_at": _now(),
        "ports": [],          # [{"port":80,"proto":"tcp","service":"http","product":"...","version":"..."}]
        "services_done": [],  # fases de enumeración ya ejecutadas, ej. ["recon_fast","recon_full","enum_http:80"]
        "findings": [],       # [{"phase":..., "summary":..., "detail":..., "severity":...}]
        "credentials": [],    # [{"service":..., "user":..., "secret":..., "source":...}]
        "exploit_candidates": [],  # sugerencias de searchsploit/msf, nunca exploit code
        "analyst_log": [],    # histórico de decisiones del analista (LLM)
        "history": [],        # log cronológico de comandos ejecutados
    }


def save(ip: str, state: dict) -> None:
    state["updated_at"] = _now()
    path = _state_path(ip)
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


def save_raw(ip: str, name: str, content: str) -> Path:
    p = target_dir(ip) / "raw" / name
    p.write_text(content)
    return p


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
