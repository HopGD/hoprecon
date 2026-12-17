#!/usr/bin/env python3
"""
Fase final: genera targets/<ip>/report.md a partir de todo lo acumulado
en state.json (puertos, hallazgos, candidatos de exploit, decisiones del
analista, histórico de comandos).

Uso:
    python3 phases/report.py 10.10.11.x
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



from lib import state as st


def build(ip: str) -> Path:
    s = st.load(ip)
    lines = []

    lines.append(f"# Informe - {ip}")
    lines.append("")
    lines.append(f"- Creado: {s['created_at']}")
    lines.append(f"- Última actualización: {s['updated_at']}")
    lines.append(f"- Fases completadas: {', '.join(s['services_done']) or 'ninguna'}")
    lines.append("")

    lines.append("## Puertos y servicios")
    if s["ports"]:
        lines.append("| Puerto | Proto | Servicio | Banner |")
        lines.append("|---|---|---|---|")
        for p in s["ports"]:
            banner = str(p.get("banner", "")).replace("|", "\\|").replace("\n", " ")
            service = str(p["service"]).replace("|", "\\|")
            lines.append(f"| {p['port']} | {p['proto']} | {service} | {banner} |")
    else:
        lines.append("_Sin puertos registrados todavía._")
    lines.append("")

    lines.append("## Vhosts / subdominios")
    vhosts = s.get("vhosts", [])
    if vhosts:
        lines.append("| Puerto | Host | Estado | Tamaño | Título / origen | Fuente |")
        lines.append("|---|---|---|---|---|---|")
        for v in vhosts:
            host = str(v.get("host", "")).replace("|", "\\|")
            title = str(v.get("title", "") or "").replace("|", "\\|")
            status = "" if v.get("status") is None else v.get("status")
            length = "" if v.get("length") is None else v.get("length")
            lines.append(
                f"| {v.get('port', '')} | {host} | {status} | {length} | {title} | {v.get('source', '')} |"
            )
    else:
        lines.append("_Sin vhosts/subdominios detectados todavía._")
    lines.append("")

    lines.append("## Rutas web descubiertas")
    web_paths = s.get("web_paths", [])
    if web_paths:
        lines.append("| Puerto | Host | Ruta | Estado | Tamaño |")
        lines.append("|---|---|---|---|---|")
        for p in web_paths[:300]:
            path = str(p.get("path", "")).replace("|", "\\|")
            host = str(p.get("host", "")).replace("|", "\\|")
            lines.append(
                f"| {p.get('port', '')} | {host} | `{path}` | {p.get('status', '')} | {p.get('size', '')} |"
            )
        if len(web_paths) > 300:
            lines.append(f"\n_... y {len(web_paths) - 300} rutas más (ver `raw/`)._")
    else:
        lines.append("_Sin rutas web registradas todavía._")
    lines.append("")

    lines.append("## Hallazgos")
    if s["findings"]:
        for f in s["findings"]:
            lines.append(f"- **[{f['severity']}]** ({f['phase']}) {f['summary']}")
            if f.get("detail"):
                lines.append("  ```")
                for l in f["detail"].splitlines()[:30]:
                    lines.append(f"  {l}")
                lines.append("  ```")
    else:
        lines.append("_Sin hallazgos todavía._")
    lines.append("")

    lines.append("## Candidatos de explotación (públicos, sin código generado)")
    if s.get("exploit_candidates"):
        for c in s["exploit_candidates"]:
            lines.append(f"- Puerto {c['port']} ({c['service']}), búsqueda: `{c['query']}`")
            for h in c["searchsploit_hits"][:5]:
                lines.append(f"  - {h}")
    else:
        lines.append("_Sin búsqueda de candidatos todavía (phases/exploit_assist.py --search)._")
    lines.append("")

    lines.append("## Decisiones del analista (LLM local)")
    if s.get("analyst_log"):
        for entry in s["analyst_log"]:
            p = entry["parsed"]
            lines.append(f"- **Siguiente fase sugerida:** `{p['siguiente_fase']}` — {p['detalle']}")
            lines.append(f"  > {p['razonamiento']}")
    else:
        lines.append("_El analista no se ha invocado en esta máquina._")
    lines.append("")

    lines.append("## Histórico de comandos ejecutados")
    lines.append("```")
    for h in s["history"]:
        lines.append(f"[{h['ts']}] ({h['phase']}, rc={h['returncode']}) {h['cmd']}")
    lines.append("```")

    out = st.target_dir(ip) / "report.md"
    out.write_text("\n".join(lines))
    print(f"[report] escrito en {out}")
    return out


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Genera targets/<ip>/report.md")
    parser.add_argument("ip", help="IP objetivo")
    args = parser.parse_args()
    build(args.ip)