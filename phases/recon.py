#!/usr/bin/env python3
"""
Fase 1: Reconocimiento. nmap rápido (todos los puertos TCP) + nmap con
detección de versión/scripts sobre los puertos encontrados.

Uso directo (además de vía orchestrator.py):
    python3 phases/recon.py 10.10.11.x
"""

from __future__ import annotations

import sys

# Al ejecutar `phases/<script>.py` directamente, Python pone `phases/` en
# sys.path[0], donde existe enum.py y "enum" tendería a tapar al módulo
# estándar `enum` (que usa argparse/re). Lo sustituimos por la raíz.
if sys.path and sys.path[0].replace("\\", "/").endswith("/phases"):
    _phases_dir = sys.path.pop(0)
    sys.path.insert(0, _phases_dir.rsplit("/", 1)[0])
else:
    _here = __file__.replace("\\", "/").rsplit("/", 1)[0]
    sys.path.insert(0, _here.rsplit("/", 1)[0])

from pathlib import Path

import argparse
import re


from lib import state as st
from lib.exec_cmd import quote as quote, run_command

PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", re.MULTILINE)


def fast_scan(ip: str) -> list[int]:
    """nmap rápido a todos los puertos TCP, solo para saber cuáles están abiertos."""
    cmd = f"nmap -Pn -T4 --min-rate 1000 -p- {quote(ip)}"
    res = run_command(cmd, timeout=600)
    s = st.load(ip)
    st.log_command(s, "recon_fast", cmd, res.returncode)
    st.save_raw(ip, "nmap_fast.txt", res.stdout + res.stderr)

    ports = []
    for line in res.stdout.splitlines():
        m = re.match(r"^(\d+)/tcp\s+open", line.strip())
        if m:
            ports.append(int(m.group(1)))

    st.mark_done(s, "recon_fast")
    st.save(ip, s)
    return ports


def full_scan(ip: str, ports: list[int]) -> dict:
    """nmap con -sC -sV sobre los puertos concretos encontrados en el fast_scan."""
    s = st.load(ip)
    if not ports:
        st.add_finding(s, "recon_full", "nmap fast no encontró puertos TCP abiertos (revisa UDP a mano si procede)")
        st.save(ip, s)
        return s

    port_list = ",".join(str(p) for p in ports)
    cmd = f"nmap -Pn -T4 -sC -sV -p{port_list} {quote(ip)}"
    res = run_command(cmd, timeout=600)
    st.log_command(s, "recon_full", cmd, res.returncode)
    st.save_raw(ip, "nmap_full.txt", res.stdout + res.stderr)

    found = []
    for m in PORT_RE.finditer(res.stdout):
        port, proto, service, extra = m.groups()
        found.append({
            "port": int(port),
            "proto": proto,
            "service": service,
            "banner": (extra or "").strip(),
        })

    s["ports"] = found
    for f in found:
        st.add_finding(
            s, "recon_full",
            f"Puerto {f['port']}/{f['proto']} abierto: {f['service']} ({f['banner']})",
        )

    st.mark_done(s, "recon_full")
    st.save(ip, s)
    return s


def run(ip: str) -> dict:
    print(f"[recon] fast scan sobre {ip}...")
    ports = fast_scan(ip)
    print(f"[recon] puertos abiertos: {ports or 'ninguno'}")
    if ports:
        print(f"[recon] full scan (-sC -sV) sobre {ports}...")
        full_scan(ip, ports)
    s = st.load(ip)
    print(f"[recon] hecho. Estado guardado en targets/{ip}/state.json")
    return s


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip", help="IP objetivo")
    args = parser.parse_args()
    run(args.ip)