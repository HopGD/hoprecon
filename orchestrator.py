#!/usr/bin/env python3
"""
Orquestador principal. Contrato pedido: python3 orchestrator.py <ip> [ips...]

Flujo por cada IP:
  1. recon.py           -> nmap fast + full
  2. enum.py             -> enumeración determinista por servicio (reglas fijas,
                            no hace falta LLM: puerto 80 -> http, 445 -> smb, etc.)
  3. exploit_assist.py --search -> candidatos públicos (searchsploit/msf search)
  4. analyst.py          -> le pregunta a tu Ollama qué tocaría después;
                            si dice "manual_review" o algo que ya no entendemos,
                            paramos y te lo dejamos a ti (no hay magia infinita)
  5. report.py           -> informe final en targets/<ip>/report.md

--auto permite encadenar automáticamente lo que recomiende el analista
(dentro de un límite de iteraciones, para no entrar en bucle). Sin --auto
se ejecuta el pipeline fijo (recon -> enum -> exploit_search -> analyst -> report)
una vez y se para ahí, mostrándote la recomendación del analista para que
decidas tú el siguiente paso manualmente.

Las herramientas se ejecutan directamente en el entorno actual (host o
contenedor): HopRecon no hace `docker exec`, tú decides dónde lo lanzas.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phases import recon, enum as enum_phase, exploit_assist, report
import analyst as analyst_mod


MAX_AUTO_ITERATIONS = 6


def pipeline_fixed(ip: str, model: str | None, force_enum: bool = False) -> None:
    print(f"\n=== {ip}: fase 1/5 recon ===")
    recon.run(ip)

    print(f"\n=== {ip}: fase 2/5 enum (servicios + contenido web + dirs/vhosts) ===")
    enum_phase.run(ip, force=force_enum)

    print(f"\n=== {ip}: fase 3/5 exploit_search ===")
    exploit_assist.search_candidates(ip)

    print(f"\n=== {ip}: fase 4/5 analyst ===")
    rec = analyst_mod.analyze(ip, model)
    print(f"[orchestrator] el analista recomienda: {rec['siguiente_fase']} - {rec['detalle']}")

    print(f"\n=== {ip}: fase 5/5 report ===")
    report.build(ip)

    print(f"\n[orchestrator] listo. Revisa targets/{ip}/report.md")
    if rec["siguiente_fase"] in ("manual_review", "exploit_search"):
        print(
            "[orchestrator] el analista sugiere revisión manual o explotación: "
            "a partir de aquí te toca a ti decidir/lanzar el módulo concreto "
            "con phases/exploit_assist.py --run-msf ..."
        )


def pipeline_auto(ip: str, model: str | None, force_enum: bool = False) -> None:
    """
    Igual que pipeline_fixed pero, tras el primer paso, sigue preguntando
    al analista y ejecutando lo que recomiende (recon/enum/exploit_search)
    hasta que diga manual_review/report o se acabe el límite de iteraciones.
    No ejecuta nunca exploits por su cuenta: eso siempre lo decides tú con
    exploit_assist.py --run-msf.
    """
    print(f"\n=== {ip}: recon inicial ===")
    recon.run(ip)

    seen_actions: set[str] = {"recon"}

    for i in range(MAX_AUTO_ITERATIONS):
        print(f"\n=== {ip}: iteración auto {i+1}/{MAX_AUTO_ITERATIONS} - preguntando al analista ===")
        rec = analyst_mod.analyze(ip, model)
        fase = rec["siguiente_fase"]
        print(f"[orchestrator] analista recomienda: {fase} ({rec['detalle']})")

        if fase in ("report", "manual_review"):
            print(f"[orchestrator] el analista pide '{fase}', paro el bucle automático aquí.")
            break

        if fase in ("recon_fast", "recon_full"):
            action = "recon"
        elif fase.startswith("enum_"):
            action = fase
        elif fase == "exploit_search":
            action = "exploit_search"
        else:
            print("[orchestrator] recomendación no reconocida, paro el bucle automático.")
            break

        if action in seen_actions:
            print(
                f"[orchestrator] el analista recomienda '{fase}', que ya se ejecutó; "
                "paro el bucle automático para evitar repetir trabajo."
            )
            break
        seen_actions.add(action)

        if action == "recon":
            recon.run(ip)
        elif action.startswith("enum_"):
            service = action[len("enum_"):]
            if service == "generic":
                service = None
            enum_phase.run(ip, only_service=service, force=force_enum)
        elif action == "exploit_search":
            exploit_assist.search_candidates(ip)

    report.build(ip)
    print(f"\n[orchestrator] listo. Revisa targets/{ip}/report.md")


def main() -> None:
    parser = argparse.ArgumentParser(description="Orquestador de recon/enum/report para Hop-Lab + HTB")
    parser.add_argument("ips", nargs="+", help="una o varias IPs objetivo")
    parser.add_argument("--auto", action="store_true", help="deja que el analista encadene fases automáticamente")
    parser.add_argument("--force-enum", action="store_true", help="repite la enumeración aunque ya estuviera hecha (útil para rehacer un target)")
    parser.add_argument("--model", default=None, help="modelo de Ollama a usar (por defecto el configurado en lib/ollama_client.py)")
    args = parser.parse_args()

    for ip in args.ips:
        if args.auto:
            pipeline_auto(ip, args.model, force_enum=args.force_enum)
        else:
            pipeline_fixed(ip, args.model, force_enum=args.force_enum)


if __name__ == "__main__":
    main()
