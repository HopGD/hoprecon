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

    os_info = s.get("os", {}) or {}
    ad = s.get("ad", {}) or {}

    lines.append(f"# Informe - {ip}")
    lines.append("")
    lines.append(f"- Creado: {s['created_at']}")
    lines.append(f"- Última actualización: {s['updated_at']}")
    lines.append(f"- Fases completadas: {', '.join(s['services_done']) or 'ninguna'}")
    lines.append(f"- Sistema operativo: {os_info.get('name') or 'no detectado'}")
    if ad.get("detected") or ad.get("domain"):
        ad_line = ad.get("domain") or "detectado (dominio desconocido)"
        if ad.get("dc_hostname") or ad.get("fqdn"):
            ad_line += f" (DC/host: {ad.get('dc_hostname') or ad.get('fqdn')})"
        lines.append(f"- Active Directory: {ad_line}")
    else:
        lines.append("- Active Directory: sin indicadores claros")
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

    lines.append("## Sistema operativo")
    if os_info.get("name"):
        lines.append(f"- **Nombre:** {os_info.get('name')}")
        if os_info.get("source"):
            lines.append(f"- **Fuente:** {os_info.get('source')}")
        if os_info.get("cpe"):
            lines.append(f"- **CPE:** {', '.join(str(c) for c in os_info.get('cpe', []))}")
        if os_info.get("hostname"):
            lines.append(f"- **Hostname:** {os_info.get('hostname')}")
        if os_info.get("domain"):
            lines.append(f"- **Dominio:** {os_info.get('domain')}")
        if os_info.get("details"):
            lines.append("- **Evidencias:**")
            lines.append("  ```")
            for d in os_info.get("details", [])[:10]:
                lines.append(f"  {d}")
            lines.append("  ```")
    else:
        lines.append("_Sistema operativo no identificado por nmap -sV/-sC._")
        lines.append("")
        lines.append("Opcional: exporta `HOPRECON_OS_DETECT=1` para intentar `nmap -O --osscan-limit`.")
    lines.append("")

    lines.append("## Active Directory")
    if ad.get("detected") or ad.get("domain") or any(
        ad.get(k) for k in ("users", "groups", "computers", "shares", "asrep_users")
    ):
        for label_txt, key in (
            ("Dominio", "domain"),
            ("Dominio NetBIOS", "netbios_domain"),
            ("Forest", "forest"),
            ("DC / host", "dc_hostname"),
            ("FQDN", "fqdn"),
            ("Base DN", "base_dn"),
            ("LDAP", "ldap_url"),
            ("Domain SID", "domain_sid"),
            ("Firma SMB", "smb_signing"),
        ):
            if ad.get(key):
                lines.append(f"- **{label_txt}:** {ad.get(key)}")
        if ad.get("ldap_anonymous"):
            lines.append("- **LDAP anónimo:** sí")
        if ad.get("asrep_users"):
            lines.append(
                f"- **AS-REP roastables ({len(ad['asrep_users'])}):** "
                + ", ".join(str(u) for u in ad["asrep_users"][:100])
            )
        for title, key in (
            ("Usuarios", "users"),
            ("Grupos", "groups"),
            ("Equipos", "computers"),
            ("Recursos SMB", "shares"),
        ):
            items = ad.get(key, []) or []
            if items:
                lines.append(f"- **{title} ({len(items)}):**")
                for item in items[:200]:
                    lines.append(f"  - {item}")
                if len(items) > 200:
                    lines.append(f"  - _... y {len(items) - 200} más_")
        if ad.get("notes"):
            lines.append("- **Notas:**")
            for note in ad.get("notes", [])[:20]:
                lines.append(f"  - {note}")
    else:
        lines.append("_Sin indicadores de Active Directory (LDAP/Kerberos/dominio SMB)._")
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