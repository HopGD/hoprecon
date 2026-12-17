#!/usr/bin/env python3
"""
Fase 1: Reconocimiento. nmap rápido (todos los puertos TCP) + nmap con
detección de versión/scripts sobre los puertos encontrados.

Además de los puertos, recon.py intenta identificar el sistema operativo
usando la información que ya dan `-sV` y `-sC` (Service Info, smb-os-discovery,
ldap-rootdse, etc.), sin lanzar un `nmap -O` extra que ralentice el escaneo.
Si quieres forzar detección activa de OS, exporta HOPRECON_OS_DETECT=1.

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
import os
import re


from lib import proxy, state as st
from lib.exec_cmd import quote as quote, run_command

PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", re.MULTILINE)

AD_PORTS = {88, 389, 464, 636, 3268, 3269}
AD_SERVICES = {"kerberos-sec", "kerberos", "kpasswd", "ldap", "ldaps", "ldapssl"}
NON_AD_DOMAINS = {"", "WORKGROUP", "LOCAL", "LOCALDOMAIN"}


def _dn_to_domain(dn: str) -> str:
    """DC=corp,DC=local -> corp.local"""
    parts = re.findall(r"(?:^|,)\s*DC=([^,]+)", dn or "", re.I)
    return ".".join(p.strip() for p in parts).lower()


def _domain_to_dn(domain: str) -> str:
    """corp.local -> DC=corp,DC=local"""
    parts = [p for p in (domain or "").strip(".").split(".") if p]
    return ",".join(f"DC={p}" for p in parts)


def _clean_smb_os(value: str) -> str:
    val = (value or "").strip().replace("\x00", "").replace("\\x00", "").strip()
    # smb-os-discovery suele repetir la versión entre paréntesis al final.
    val = re.sub(r"\s+\((?:Windows|Microsoft).*\)\s*$", "", val, flags=re.I).strip()
    return val[:180]


def _linux_flavor(text: str) -> str:
    low = (text or "").lower()
    for name in ("ubuntu", "debian", "kali", "alpine", "fedora", "centos", "rocky", "arch"):
        if re.search(rf"\b{re.escape(name)}\b", low):
            return name.capitalize()
    return ""


def parse_nmap_details(output: str, found_ports: list[dict] | None = None) -> tuple[dict, dict]:
    """Extrae OS y datos AD/SMB de la salida de `nmap -sC -sV` (sin escaneo extra).

    Devuelve (os_info, ad_seed). Son diccionarios listos para mezclar en state.json.
    """
    text = output or ""
    found_ports = found_ports or []

    service_os: list[str] = []
    cpes: list[str] = []
    os_details: list[str] = []
    service_info_lines: list[str] = []
    smb: dict[str, str] = {}
    ldap: dict[str, object] = {}
    smb_signing: list[str] = []

    current_script: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()

        if not stripped.startswith("|"):
            current_script = None
            m = re.match(r"^Service Info:\s*(.+)$", stripped)
            if m:
                info = m.group(1).strip()
                if info and info not in service_info_lines:
                    service_info_lines.append(info)
                for os_match in re.finditer(r"\bOS:\s*([^;]+)", info):
                    val = os_match.group(1).strip()
                    if val and val not in service_os:
                        service_os.append(val)
                for cpe_match in re.finditer(r"\bCPE:\s*([^;]+)", info):
                    val = cpe_match.group(1).strip()
                    if val and val not in cpes:
                        cpes.append(val)
                continue
            m = re.match(r"^(?:OS details|Running|Aggressive OS guesses):\s*(.+)$", stripped)
            if m:
                val = m.group(1).strip()
                if val and val not in os_details:
                    os_details.append(val)
                continue
            m = re.match(r"^OS CPE:\s*(.+)$", stripped)
            if m:
                for val in re.split(r"\s+", m.group(1).strip()):
                    if val.startswith("cpe:") and val not in cpes:
                        cpes.append(val)
                continue
            continue

        # Línea de script NSE: "| ..." o "|_ ..."
        content = stripped[1:]
        if content.startswith("_"):
            content = content[1:]
        content = content.strip()
        if not content:
            continue

        header = re.match(
            r"^(smb-os-discovery|smb2-security-mode|ldap-rootdse|smb-enum-domains|"
            r"smb-enum-users|krb5-enum-users):\s*$",
            content,
        )
        if header:
            current_script = header.group(1)
            continue

        if current_script == "smb-os-discovery":
            fm = re.match(
                r"^(OS|Computer name|NetBIOS computer name|Domain name|Forest name|FQDN):\s*(.*)$",
                content,
            )
            if fm:
                key = fm.group(1)
                val = fm.group(2).strip().replace("\x00", "").replace("\\x00", "").strip()
                if val and not val.lower().startswith("unknown"):
                    smb.setdefault(key, val)
            continue

        if current_script == "ldap-rootdse":
            fm = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", content)
            if fm:
                key, val = fm.group(1), fm.group(2).strip()
                if not val:
                    continue
                if key == "namingContexts":
                    existing = ldap.setdefault(key, [])
                    if isinstance(existing, list) and val not in existing:
                        existing.append(val)
                elif key in (
                    "defaultNamingContext",
                    "rootDomainNamingContext",
                    "dnsHostName",
                    "serverName",
                    "ldapServiceName",
                    "domainControllerFunctionality",
                    "forestFunctionality",
                    "domainFunctionality",
                ):
                    ldap.setdefault(key, val)
            continue

        if current_script == "smb2-security-mode":
            if "Message signing" in content:
                msg = content.strip()
                if msg and msg not in smb_signing:
                    smb_signing.append(msg)
            continue

    smb_os = _clean_smb_os(smb.get("OS", ""))
    banners = " ".join(str(p.get("banner", "") or "") for p in found_ports)
    combined_text = text + "\n" + banners
    details: list[str] = list(service_info_lines[:5])

    name = ""
    source = ""
    if smb_os:
        name = smb_os
        source = "nmap smb-os-discovery"
        details.append(f"smb-os-discovery: OS={smb_os}")
    elif service_os:
        name = service_os[0]
        source = "nmap -sV (Service Info)"
        if name.lower().startswith("linux"):
            flavor = _linux_flavor(combined_text)
            if flavor:
                name = f"Linux ({flavor})"
    elif os_details:
        name = os_details[0]
        source = "nmap OS detection"
    else:
        # Fallback conservador con pistas claras de banner/servicios.
        flavor = _linux_flavor(combined_text)
        if flavor and re.search(r"\b(linux|ubuntu|debian|kali)\b", combined_text, re.I):
            name = f"Linux ({flavor})"
            source = "inferido de banners/servicios"

    if os_details:
        details.extend(os_details[:4])

    hostname = smb.get("Computer name", "") or smb.get("FQDN", "")
    if not hostname and isinstance(ldap.get("dnsHostName"), str):
        hostname = str(ldap["dnsHostName"])
    domain = smb.get("Domain name", "")
    if not domain:
        domain = _dn_to_domain(str(ldap.get("rootDomainNamingContext", "")))
    if not domain:
        domain = _dn_to_domain(str(ldap.get("defaultNamingContext", "")))

    os_info = {
        "name": name,
        "source": source,
        "cpe": cpes[:10],
        "details": details[:10],
        "hostname": hostname,
        "domain": domain,
    }

    port_indicators = any(
        int(p.get("port", 0)) in AD_PORTS or str(p.get("service", "")).lower() in AD_SERVICES
        for p in found_ports
    )
    domain_indicates_ad = bool(domain) and domain.upper() not in NON_AD_DOMAINS
    raw_netbios = smb.get("Domain name", "")
    netbios_domain = raw_netbios if raw_netbios and "." not in raw_netbios else ""
    ad_seed = {
        "detected": bool(port_indicators or domain_indicates_ad),
        "domain": domain,
        "netbios_domain": netbios_domain,
        "forest": smb.get("Forest name", ""),
        "dc_hostname": smb.get("Computer name", ""),
        "fqdn": smb.get("FQDN", "") or (str(ldap.get("dnsHostName", "")) if ldap.get("dnsHostName") else ""),
        "base_dn": str(ldap.get("defaultNamingContext", "") or ldap.get("rootDomainNamingContext", "")),
        "smb_signing": smb_signing[0] if smb_signing else "",
    }
    if not ad_seed["base_dn"] and domain:
        ad_seed["base_dn"] = _domain_to_dn(domain)
    return os_info, ad_seed


def _proxy_scan_type() -> str:
    """nmap debe usar TCP connect cuando va por proxychains (no hay raw SYN)."""
    return " -sT -n" if proxy.active() else ""


def _proxy_fast_ports() -> str:
    """Puertos del fast scan. En modo máscara, top-1000 por defecto.

    HOPRECON_PROXY_NMAP_PORTS admite:
      - vacío/top/default -> --top-ports 1000
      - all               -> -p- (todos; puede ser muy lento vía proxy)
      - un número         -> --top-ports N
      - rango/lista       -> -p<rango> (ej. 1-1000,22,80,443)
    """
    if not proxy.active():
        return "-p-"
    raw = os.environ.get("HOPRECON_PROXY_NMAP_PORTS", "").strip().lower()
    if raw in ("", "top", "default"):
        return "--top-ports 1000"
    if raw == "all":
        return "-p-"
    if raw.isdigit():
        return f"--top-ports {raw}"
    return f"-p{raw}"


def _merge_ad_seed(state: dict, seed: dict) -> None:
    ad = state.setdefault("ad", {})
    for key, value in seed.items():
        if key in ("users", "groups", "computers", "shares", "asrep_users", "sources", "notes"):
            continue
        if key == "detected":
            if value:
                ad["detected"] = True
            continue
        if value and not ad.get(key):
            ad[key] = value


def fast_scan(ip: str) -> list[int]:
    """nmap rápido a todos los puertos TCP, solo para saber cuáles están abiertos."""
    scan_type = _proxy_scan_type()
    ports_arg = _proxy_fast_ports()
    cmd = f"nmap -Pn -T4{scan_type} --min-rate 1000 {ports_arg} {quote(ip)}"
    res = run_command(cmd, timeout=600)
    s = st.load(ip)
    if proxy.active():
        st.add_finding(
            s, "recon_fast",
            f"Modo máscara/proxychains activo: nmap usa TCP connect (-sT) y {ports_arg}",
            detail="El escaneo va por la cadena de proxychains; puede ser más lento que un escaneo directo.",
            severity="info",
        )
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
    cmd = f"nmap -Pn -T4{_proxy_scan_type()} -sC -sV -p{port_list} {quote(ip)}"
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

    os_info, ad_seed = parse_nmap_details(res.stdout, found)

    # Detección activa de OS opcional: solo si el usuario la pide y -sV/-sC
    # no ha dado nada. Por defecto no se añade tiempo al escaneo.
    if not os_info.get("name") and os.environ.get("HOPRECON_OS_DETECT", "0").strip() == "1":
        if proxy.active():
            st.add_finding(
                s, "recon_full",
                "Detección activa de OS omitida en modo máscara: nmap -O no funciona a través de proxychains",
                severity="low",
            )
        else:
            os_cmd = f"nmap -Pn -T4 -O --osscan-limit -p{port_list} {quote(ip)}"
            os_res = run_command(os_cmd, timeout=180)
            st.save_raw(ip, "nmap_os.txt", os_res.stdout + os_res.stderr)
            st.log_command(s, "recon_full", os_cmd, os_res.returncode)
            extra_os, _ = parse_nmap_details(os_res.stdout, found)
            if extra_os.get("name"):
                os_info = extra_os

    s["ports"] = found
    s["os"] = os_info
    _merge_ad_seed(s, ad_seed)

    for f in found:
        st.add_finding(
            s, "recon_full",
            f"Puerto {f['port']}/{f['proto']} abierto: {f['service']} ({f['banner']})",
        )

    if os_info.get("name"):
        detail_parts = []
        if os_info.get("source"):
            detail_parts.append(f"Fuente: {os_info['source']}")
        if os_info.get("cpe"):
            detail_parts.append("CPE: " + ", ".join(os_info["cpe"]))
        if os_info.get("details"):
            detail_parts.append("Evidencias: " + " | ".join(os_info["details"][:4]))
        st.add_finding(
            s, "recon_full",
            f"Sistema operativo detectado: {os_info['name']}",
            detail="\n".join(detail_parts),
        )
    else:
        st.add_finding(
            s, "recon_full",
            "Sistema operativo no identificado por nmap -sV/-sC",
            detail="Opcional: exporta HOPRECON_OS_DETECT=1 para intentar nmap -O --osscan-limit.",
            severity="low",
        )

    if ad_seed.get("domain") or ad_seed.get("detected"):
        parts = []
        if ad_seed.get("domain"):
            parts.append(f"dominio {ad_seed['domain']}")
        if ad_seed.get("dc_hostname"):
            parts.append(f"host {ad_seed['dc_hostname']}")
        if ad_seed.get("smb_signing"):
            parts.append(f"firma SMB: {ad_seed['smb_signing']}")
        st.add_finding(
            s, "recon_full",
            "Indicios de Active Directory / dominio detectados"
            + (": " + ", ".join(parts) if parts else ""),
        )

    st.mark_done(s, "recon_full")
    st.save(ip, s)

    if os_info.get("name"):
        print(f"[recon] sistema operativo: {os_info['name']}")
    else:
        print("[recon] sistema operativo: no detectado por nmap -sV/-sC")
    if ad_seed.get("domain"):
        print(f"[recon] dominio detectado: {ad_seed['domain']}")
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
    parser.add_argument(
        "--mask", "--enmask", "--anonymize", dest="mask", action="store_true",
        help="relanza bajo proxychains para enmascarar la IP (requiere proxychains configurado)",
    )
    args = parser.parse_args()
    if args.mask:
        os.environ["HOPRECON_PROXY"] = "1"
    proxy.maybe_reexec(__file__, sys.argv[1:])
    if proxy.active():
        print(f"[proxy] modo máscara activo: {proxy.describe()}")
    run(args.ip)
