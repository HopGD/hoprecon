#!/usr/bin/env python3
"""
Orquestador principal.

Uso:
    hoprecon <ip|host> [<ip|host> ...] [opciones]
    python3 orchestrator.py <ip|host> [<ip|host> ...] [opciones]

También acepta una lista de objetivos en un fichero (uno por línea, se
ignoran líneas vacías y comentarios con #):

    hoprecon -f targets.txt
    hoprecon 10.10.11.1,10.10.11.2

Los resultados se guardan en `targets/<objetivo>/` **dentro del directorio
desde el que lanzas el comando**, no en la carpeta donde está instalado
HopRecon. Así puedes tener el código en /opt/hoprecon y lanzarlo desde
cualquier directorio sin mezclar todos los targets en una única carpeta.

Puedes cambiar la raíz de salida con HOPRECON_TARGETS_DIR=/ruta/a/targets.

Si conoces usuarios de Active Directory, pásalos con --users-file (o
HOPRECON_AD_USERS_FILE): se usarán en AS-REP roasting para todos los objetivos.

Con --mask (alias --enmask/--anonymize) HopRecon se relanza bajo proxychains
para que el tráfico de red salga por tu cadena de proxies. Requiere proxychains
instalado y configurado; nmap se fuerza a TCP connect (-sT).

Flujo por cada objetivo:
  1. recon.py           -> nmap fast + full (incluye OS de -sV/-sC y datos SMB/LDAP)
  2. enum.py             -> enumeración determinista por servicio (reglas fijas,
                            no hace falta LLM: puerto 80 -> http, 445 -> smb, etc.).
                            Si detecta indicadores AD (LDAP/Kerberos/dominio SMB)
                            ejecuta enum_ad (LDAP, SMB/RPC, AS-REP...).
  3. exploit_assist.py --search -> candidatos públicos (searchsploit/msf search)
  4. analyst.py          -> le pregunta a tu Ollama qué tocaría después;
                            si dice "manual_review" o algo que ya no entendemos,
                            paramos y te lo dejamos a ti (no hay magia infinita)
  5. report.py           -> informe final en targets/<objetivo>/report.md

--auto permite encadenar automáticamente lo que recomiende el analista
(dentro de un límite de iteraciones, para no entrar en bucle). Sin --auto
se ejecuta el pipeline fijo (recon -> enum -> exploit_search -> analyst -> report)
una vez y se para ahí, mostrándote la recomendación del analista para que
decidas tú el siguiente paso manualmente.

--no-llm salta el analista (útil si Ollama no está disponible o no quieres
esperar). Las herramientas se ejecutan directamente en el entorno actual
(host o contenedor): HopRecon no hace `docker exec`, tú decides dónde lo lanzas.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phases import access as access_phase, classify, recon, enum as enum_phase, exploit_assist, report
import analyst as analyst_mod
from lib import proxy, state as st


MAX_AUTO_ITERATIONS = 6


def normalize_target(value: str) -> str:
    """Limpia un objetivo: quita esquema, path, usuario y :puerto."""
    target = (value or "").strip().strip("\"'")
    target = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", target)
    target = target.split("/", 1)[0]
    target = target.rsplit("@", 1)[-1]
    # [2001:db8::1]:80 -> 2001:db8::1
    if target.startswith("[") and "]" in target:
        target = target[1 : target.index("]")]
    elif target.count(":") == 1:
        host, port = target.split(":", 1)
        if port.isdigit():
            target = host
    return target.strip()


def _read_targets_file(path: str) -> list[str]:
    try:
        text = Path(os.path.expanduser(path)).read_text(errors="replace")
    except OSError as e:
        print(f"[orchestrator] no se pudo leer {path}: {e}", file=sys.stderr)
        return []
    lines = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def expand_targets(args: list[str], files: list[str]) -> list[str]:
    raw: list[str] = []
    for path in files:
        raw.extend(_read_targets_file(path))

    for arg in args:
        expanded = os.path.expanduser(arg)
        if os.path.isfile(expanded):
            raw.extend(_read_targets_file(expanded))
        else:
            raw.append(arg)

    targets: list[str] = []
    seen: set[str] = set()
    for item in raw:
        for part in re.split(r"[\s,]+", item.strip()):
            if not part or part.startswith("#"):
                continue
            target = normalize_target(part)
            if target and target not in seen:
                seen.add(target)
                targets.append(target)
    return targets


def pipeline_fixed(
    ip: str,
    model: str | None,
    force_enum: bool = False,
    no_llm: bool = False,
    users_file: str | None = None,
    no_access: bool = False,
) -> None:
    print(f"\n=== {ip}: fase 1/7 recon ===")
    recon.run(ip)

    print(f"\n=== {ip}: fase 2/7 enum (servicios + web + dirs/vhosts + AD si aplica) ===")
    enum_phase.run(ip, force=force_enum, users_file=users_file)

    print(f"\n=== {ip}: fase 3/7 classify (entorno + plan determinista, sin LLM) ===")
    classify.run(ip)

    print(f"\n=== {ip}: fase 4/7 access (reutilización de credenciales ya descubiertas) ===")
    if no_access:
        print("[orchestrator] fase access omitida (--no-access)")
    else:
        access_phase.run(ip)

    print(f"\n=== {ip}: fase 5/7 exploit_search ===")
    exploit_assist.search_candidates(ip)

    print(f"\n=== {ip}: fase 6/7 analyst ===")
    if no_llm:
        rec = {
            "siguiente_fase": "manual_review",
            "detalle": "analista desactivado con --no-llm",
        }
        print("[orchestrator] analista omitido (--no-llm)")
    else:
        rec = analyst_mod.analyze(ip, model)
        print(f"[orchestrator] el analista recomienda: {rec['siguiente_fase']} - {rec['detalle']}")

    print(f"\n=== {ip}: fase 7/7 report ===")
    report.build(ip)

    out = st.target_dir(ip) / "report.md"
    print(f"\n[orchestrator] listo. Revisa {out}")
    s = st.load(ip)
    if any(a.get("result") == "success" for a in s.get("access", [])):
        print(
            "[orchestrator] ¡acceso confirmado con credenciales reutilizadas! "
            "Revisa la sección 'Accesos confirmados' del report antes de seguir."
        )
    if no_llm:
        print(
            "[orchestrator] pipeline completado sin analista (--no-llm): "
            "revisa los hallazgos y decide el siguiente paso manualmente."
        )
    elif rec["siguiente_fase"] in ("manual_review", "exploit_search"):
        print(
            "[orchestrator] el analista sugiere revisión manual o explotación: "
            "a partir de aquí te toca a ti decidir/lanzar el módulo concreto "
            "con phases/exploit_assist.py --run-msf ..."
        )


def pipeline_auto(
    ip: str,
    model: str | None,
    force_enum: bool = False,
    no_llm: bool = False,
    users_file: str | None = None,
    no_access: bool = False,
) -> None:
    """
    Tras el recon inicial, en cada iteración:
      1. classify.run() reclasifica el entorno y recalcula el plan
         determinista (sin LLM) a partir de TODO lo acumulado en state.json.
      2. Si hay LLM (sin --no-llm), también se le pregunta al analista;
         su recomendación se imprime como narrativa/contexto, pero quien
         decide la acción a ejecutar es el plan determinista de classify.py
         (así --auto funciona igual de bien con o sin Ollama levantado).
      3. Se ejecuta el primer paso del plan que no se haya ejecutado ya.

    Se para en cuanto el plan dice 'report'/'manual_review', repite una
    acción ya hecha, o se agota MAX_AUTO_ITERATIONS. Nunca ejecuta un
    exploit por su cuenta: la única acción "ofensiva" que este bucle puede
    tomar es access_attempt (reutilizar credenciales YA descubiertas,
    phases/access.py); lanzar un módulo de Metasploit siempre lo decides
    tú con exploit_assist.py --run-msf.
    """
    print(f"\n=== {ip}: recon inicial ===")
    recon.run(ip)

    seen: set[str] = set()

    for i in range(MAX_AUTO_ITERATIONS):
        print(f"\n=== {ip}: iteración auto {i+1}/{MAX_AUTO_ITERATIONS} ===")
        classified = classify.run(ip)
        steps = classified["plan"]

        if not no_llm:
            rec = analyst_mod.analyze(ip, model)
            print(f"[orchestrator] analista (narrativa): {rec['siguiente_fase']} - {rec['detalle']}")

        if not steps:
            print("[orchestrator] el plan determinista no tiene más pasos pendientes, paro el bucle.")
            break

        step = steps[0]
        action = step["action"]
        detail = step.get("detail") or action

        if action in ("report", "manual_review"):
            print(f"[orchestrator] plan pide '{action}' ({step['reason']}), paro el bucle automático aquí.")
            break

        dedupe_key = detail if action.startswith("enum_") else action
        if dedupe_key in seen:
            print(
                f"[orchestrator] el plan recomienda '{action}' ({detail}), que ya se ejecutó en esta sesión; "
                "paro el bucle automático para evitar repetir trabajo."
            )
            break
        seen.add(dedupe_key)

        print(f"[orchestrator] ejecutando: {action} - {step['reason']}")

        if action == "recon":
            # Defensivo: en pipeline_auto el recon inicial ya se lanzó antes
            # del bucle, así que classify.plan() normalmente no vuelve a
            # pedir esto. Se deja por si el plan se invoca de otra forma.
            recon.run(ip)
        elif action.startswith("enum_"):
            service = action[len("enum_"):]
            if service == "generic":
                service = None
            enum_phase.run(ip, only_service=service, force=force_enum, users_file=users_file)
        elif action == "access_attempt":
            if no_access:
                print("[orchestrator] plan recomienda access_attempt, pero --no-access está activo; se omite")
            else:
                access_phase.run(ip)
        elif action == "exploit_search":
            exploit_assist.search_candidates(ip)
        else:
            print(f"[orchestrator] acción '{action}' no reconocida, paro el bucle automático.")
            break

    report.build(ip)
    out = st.target_dir(ip) / "report.md"
    print(f"\n[orchestrator] listo. Revisa {out}")
    s = st.load(ip)
    if any(a.get("result") == "success" for a in s.get("access", [])):
        print(
            "[orchestrator] ¡acceso confirmado con credenciales reutilizadas! "
            "Revisa la sección 'Accesos confirmados' del report antes de seguir."
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Orquestador de recon/enum/report para Hop-Lab + HTB"
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="una o varias IPs/hosts, una lista separada por comas o la ruta a un fichero",
    )
    parser.add_argument(
        "-f", "--targets-file", action="append", default=[],
        help="fichero con un objetivo por línea (se ignoran comentarios con #); se puede repetir",
    )
    parser.add_argument("--auto", action="store_true", help="deja que el analista encadene fases automáticamente")
    parser.add_argument("--force-enum", action="store_true", help="repite la enumeración aunque ya estuviera hecha (útil para rehacer un target)")
    parser.add_argument("--model", default=None, help="modelo de Ollama a usar (por defecto el configurado en lib/ollama_client.py)")
    parser.add_argument("--no-llm", action="store_true", help="no llama a Ollama; hace recon/enum/exploit_search/report y para")
    parser.add_argument(
        "--no-access", action="store_true",
        help="no intenta reutilizar credenciales ya descubiertas contra ssh/ftp/smb/http-basic (fase access)",
    )
    parser.add_argument(
        "--domain", default=None,
        help="dominio base para probar vhosts/subdominios (ej. target.htb); equivale a HOPRECON_DOMAIN",
    )
    parser.add_argument(
        "--users-file", "--userlist", dest="users_file", default=None,
        help="fichero con usuarios conocidos (uno por línea) para AD/AS-REP; se aplica a todos los objetivos",
    )
    parser.add_argument(
        "--mask", "--enmask", "--anonymize", dest="mask", action="store_true",
        help="relanza bajo proxychains para enmascarar la IP (requiere proxychains configurado); nmap usará -sT",
    )
    args = parser.parse_args()

    if not args.targets and not args.targets_file:
        parser.error("indica al menos un objetivo o usa -f/--targets-file")

    if args.domain:
        os.environ["HOPRECON_DOMAIN"] = args.domain.strip().strip(".")

    if args.mask:
        os.environ["HOPRECON_PROXY"] = "1"
    proxy.maybe_reexec(__file__, sys.argv[1:])
    if proxy.active():
        print(f"[proxy] modo máscara activo: {proxy.describe()}")

    users_file = None
    if args.users_file:
        users_file = os.path.expanduser(args.users_file)
        if not os.path.isfile(users_file):
            parser.error(f"no existe el fichero de usuarios: {args.users_file}")

    targets = expand_targets(args.targets, args.targets_file)
    if not targets:
        parser.error("no se encontró ningún objetivo válido")

    root = st.targets_root()
    print(f"[orchestrator] objetivos: {', '.join(targets)}")
    print(f"[orchestrator] salida: {root}/<objetivo>/")

    for ip in targets:
        if args.auto:
            pipeline_auto(
                ip, args.model, force_enum=args.force_enum,
                no_llm=args.no_llm, users_file=users_file, no_access=args.no_access,
            )
        else:
            pipeline_fixed(
                ip, args.model, force_enum=args.force_enum,
                no_llm=args.no_llm, users_file=users_file, no_access=args.no_access,
            )


if __name__ == "__main__":
    main()
