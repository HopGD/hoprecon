#!/usr/bin/env python3
"""
Fase final: genera targets/<ip>/report.md a partir de todo lo acumulado
en state.json (puertos, hallazgos, candidatos de exploit, decisiones del
analista, histórico de comandos).

Uso:
    python3 phases/report.py 10.10.11.x
"""

from __future__ import annotations

import os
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


_STATIC_DIRS = {
    "css", "js", "images", "img", "static", "assets", "fonts", "media",
    "icons", "styles", "scripts",
}


def _web_analysis_lines(s: dict) -> list[str]:
    """Análisis determinista del web, útil aunque el LLM responda corto."""
    paths = s.get("web_paths", []) or []
    vhosts = s.get("vhosts", []) or []
    ip = s.get("ip", "<IP>")
    lines: list[str] = []

    if not paths:
        lines.append(
            "_No hay rutas web registradas. Si el puerto HTTP/HTTPS está abierto, "
            "revisa `raw/http_home_*.txt` y relanza `enum_http`._"
        )
        return lines

    by_port: dict = {}
    for p in paths:
        by_port.setdefault(p.get("port"), []).append(p)

    exts = os.environ.get(
        "HOPRECON_EXTENSIONS", "php,html,htm,txt,json,bak,old,zip"
    ).strip()
    wordlist = os.environ.get("HOPRECON_WORDLIST", "").strip() or (
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
    )

    commands: list[str] = []
    for port, items in sorted(by_port.items(), key=lambda kv: str(kv[0])):
        scheme = "https" if port in (443, 8443) else "http"
        statuses: dict = {}
        dirs: list[str] = []
        files: list[str] = []
        protected: list[str] = []
        for p in items:
            status = p.get("status")
            statuses[status] = statuses.get(status, 0) + 1
            path = str(p.get("path") or "")
            last = path.rstrip("/").rsplit("/", 1)[-1]
            if (
                status in (301, 302, 307, 308)
                and last
                and "." not in last
                and last.lower() not in _STATIC_DIRS
            ):
                candidate = path.rstrip("/") + "/"
                if candidate not in dirs:
                    dirs.append(candidate)
            elif status in (200, 204) and "." in last:
                files.append(f"{path} [{status}]")
            elif status in (401, 403):
                protected.append(f"{path} [{status}]")

        status_txt = ", ".join(
            f"{k}: {v}" for k, v in sorted(statuses.items(), key=lambda x: str(x[0]))
        )
        lines.append(f"- **Puerto {port}:** {len(items)} rutas ({status_txt})")

        if dirs:
            lines.append(
                "  - Directorios candidatos a recursión: "
                + ", ".join(f"`{d}`" for d in dirs[:20])
            )
            for d in dirs[:5]:
                entry = next(
                    (
                        p for p in items
                        if str(p.get("path") or "").rstrip("/") + "/" == d
                    ),
                    None,
                )
                host = (entry or {}).get("host") or ip
                cmd = (
                    f"gobuster dir -u {scheme}://{ip}:{port}{d} "
                    f"-w {wordlist} -x {exts} -t 30"
                )
                if host and host != ip:
                    cmd += f" -H 'Host: {host}'"
                commands.append(cmd)

        if files:
            lines.append(
                "  - Ficheros con respuesta 200: "
                + ", ".join(f"`{f}`" for f in files[:20])
            )
            lines.append(
                "    - Revisa su contenido, parámetros y backups con el mismo "
                "nombre (`~`, `.bak`, `.old`, `.zip`)."
            )

        if protected:
            lines.append(
                "  - Rutas protegidas/denegadas: "
                + ", ".join(f"`{p}`" for p in protected[:20])
            )
            lines.append(
                "    - Prueba métodos (OPTIONS/POST), extensiones, rutas hijas, "
                "credenciales por defecto y bypass de 403."
            )

    if commands:
        lines.append("")
        lines.append("**Comandos de recursión sugeridos:**")
        lines.append("```bash")
        lines.extend(commands[:10])
        lines.append("```")

    if not vhosts:
        lines.append(
            "- **Vhosts:** no se detectaron. Si el objetivo usa un dominio, "
            "prueba `--domain <dominio>` con otra wordlist "
            "(`HOPRECON_VHOST_WORDLIST`) o revisa el `Host` que espera la app."
        )
    else:
        hosts = ", ".join(str(v.get("host")) for v in vhosts[:20])
        lines.append(f"- **Vhosts detectados:** {hosts}.")
    return lines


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
    env = s.get("environment", {}) or {}
    if env.get("primary"):
        lines.append(f"- Entorno detectado: **{env['primary']}** (tags: {', '.join(env.get('tags', []))})")
    lines.append("")

    lines.append("## Entorno detectado")
    if env.get("tags"):
        lines.append(f"- **Clasificación principal:** `{env.get('primary')}`")
        lines.append(f"- **Todas las etiquetas:** {', '.join(f'`{t}`' for t in env.get('tags', []))}")
        for n in env.get("notes", []):
            lines.append(f"- {n}")
    else:
        lines.append("_Sin clasificar todavía (lanza `phases/classify.py <ip>`)._")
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

    lines.append("## Análisis web y siguiente fuzzing")
    lines.extend(_web_analysis_lines(s))
    lines.append("")

    lines.append("## Credenciales / secretos encontrados")
    if s.get("credentials"):
        lines.append(
            "_Detectados automáticamente en ficheros descargados (FTP/SMB anónimo, "
            "backups extraídos, etc.). No se han probado contra ningún servicio: "
            "revísalos y decide tú dónde reutilizarlos._"
        )
        lines.append("")
        lines.append("| Servicio | Secreto | Origen |")
        lines.append("|---|---|---|")
        for c in s["credentials"]:
            secret = (c.get("secret") or "").replace("|", "\\|")
            source = (c.get("source") or "").replace("|", "\\|")
            lines.append(f"| {c.get('service','')} | `{secret}` | {source} |")
    else:
        lines.append(
            "_Ninguno todavía. Si hay FTP/SMB anónimo o un backup descargado, "
            "revisa `loot/` y relanza enum con `--force-enum` tras instalar las "
            "herramientas que falten._"
        )
    lines.append("")

    lines.append("## Accesos confirmados")
    access = s.get("access", []) or []
    successes = [a for a in access if a.get("result") == "success"]
    if successes:
        lines.append(
            "_Reutilización de credenciales ya descubiertas (phases/access.py). "
            "No se ha ejecutado nada más allá de confirmar el login: el siguiente "
            "paso (leer flags, escalar, etc.) es manual._"
        )
        lines.append("")
        lines.append("| Método | Objetivo | Usuario | Secreto | Evidencia |")
        lines.append("|---|---|---|---|---|")
        for a in successes:
            secret = (a.get("secret") or "").replace("|", "\\|")
            evidence = (a.get("evidence") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {a.get('method','')} | {ip}:{a.get('port','')} | {a.get('user','')} "
                f"| `{secret}` | {evidence} |"
            )
    elif access:
        lines.append(f"_{len(access)} intento(s) de reutilización de credenciales, ninguno exitoso._")
    else:
        lines.append("_Sin intentos todavía (`phases/access.py <ip>`, o automático si hay credenciales conocidas)._")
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
        for idx, entry in enumerate(s["analyst_log"], start=1):
            p = entry.get("parsed", {}) or {}
            lines.append(f"### Análisis {idx}")
            lines.append(f"- **Siguiente fase sugerida:** `{p.get('siguiente_fase', 'manual_review')}` — {p.get('detalle', '')}")
            analisis = p.get("analisis") or p.get("razonamiento")
            if analisis:
                lines.append("")
                lines.append(analisis)
            for title, key in (
                ("Hallazgos clave", "hallazgos_clave"),
                ("Web y fuzzing", "web_fuzzing"),
                ("Riesgos o bloqueos", "riesgos"),
            ):
                items = p.get(key) or []
                if items:
                    lines.append("")
                    lines.append(f"**{title}:**")
                    for item in items:
                        lines.append(f"- {item}")
            comandos = p.get("comandos_sugeridos") or []
            if comandos:
                lines.append("")
                lines.append("**Comandos sugeridos:**")
                lines.append("```bash")
                for cmd in comandos:
                    lines.append(cmd)
                lines.append("```")
            lines.append("")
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