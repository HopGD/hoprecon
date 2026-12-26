#!/usr/bin/env python3
"""
Fase de acceso: reutilización de credenciales YA DESCUBIERTAS (lib/secrets.py,
AS-REP, etc. -> state["credentials"] / state["candidate_usernames"]) contra
los servicios de autenticación que recon.py/enum.py ya vieron abiertos
(SSH, FTP, SMB, HTTP Basic Auth).

Esto es el patrón "password reuse" tal cual: una clave de Wi-Fi filtrada
que también sirve por SSH (Wifinetic), una contraseña de un .env que
también sirve por FTP, etc. Reglas que esta fase respeta siempre:

  - SOLO prueba pares (usuario, secreto) que YA aparecen en state.json.
    Nunca genera contraseñas, nunca usa un diccionario/wordlist, nunca
    hace fuerza bruta a ciegas. Si no hay credenciales descubiertas, esta
    fase no hace nada (ni falla ni se "inventa" nada que probar).
  - Nunca explota una vulnerabilidad: usa los mecanismos de login
    normales de cada servicio (ssh/ftp/smbclient/HTTP Basic), igual que
    haría un operador humano probando una contraseña a mano.
  - Tras un acceso confirmado NO hace NADA más por su cuenta: no ejecuta
    comandos arbitrarios, no escala privilegios, no lee flags. Guarda el
    resultado en state["access"] y en el report para que decidas tú el
    siguiente paso (por eso el "echo" de comprobación de SSH es fijo y
    conocido, nunca un comando que tú pases).
  - Acotada por HOPRECON_ACCESS_MAX_ATTEMPTS para que nunca se convierta,
    sin querer, en un spray de credenciales a gran escala.

Uso directo:
    python3 phases/access.py 10.10.11.x
"""

from __future__ import annotations

import base64
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

if sys.path and sys.path[0].replace("\\", "/").endswith("/phases"):
    _phases_dir = sys.path.pop(0)
    sys.path.insert(0, _phases_dir.rsplit("/", 1)[0])
else:
    _here = __file__.replace("\\", "/").rsplit("/", 1)[0]
    sys.path.insert(0, _here.rsplit("/", 1)[0])

import ftplib

from lib import state as st
from lib.exec_cmd import quote, run_command, tool_available

MAX_ATTEMPTS_DEFAULT = 40


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


@dataclass
class Attempt:
    service: str
    port: int
    user: str
    secret: str
    secret_source: str

    def key(self) -> tuple:
        return (self.service, self.port, self.user, self.secret)


def _credential_pairs(s: dict) -> list[tuple[str, str, str]]:
    """
    (usuario, secreto, origen) a partir de state["credentials"] +
    state["candidate_usernames"]. Si una credencial ya trae usuario, se
    usa tal cual; si no, se cruza con los usuarios candidatos conocidos
    (acotado, nunca con una wordlist externa).
    """
    pairs: list[tuple[str, str, str]] = []
    users = list(dict.fromkeys(s.get("candidate_usernames", []) + ["root"]))
    max_users_per_secret = _env_int("HOPRECON_ACCESS_MAX_USERS_PER_SECRET", 6)

    for cred in s.get("credentials", []):
        secret = (cred.get("secret") or "").strip()
        if not secret:
            continue
        source = cred.get("source", "")
        user = (cred.get("user") or "").strip()
        if user:
            pairs.append((user, secret, source))
        else:
            for u in users[:max_users_per_secret]:
                pairs.append((u, secret, source))
    return pairs


def _targets(s: dict) -> dict[str, list]:
    """Puertos abiertos por tipo de servicio de autenticación.

    Deduplica puertos (un mismo puerto puede aparecer dos veces en
    state["ports"] si nmap lo reportó en más de un escaneo) y descarta
    cualquier entrada sin número de puerto válido: un `port` a None/0
    haría que ftplib/smbclient fallaran con un TypeError en vez de un
    simple intento fallido.
    """
    out: dict[str, list] = {"ssh": [], "ftp": [], "smb": [], "http_basic": []}
    seen_ports: dict[str, set] = {"ssh": set(), "ftp": set(), "smb": set()}
    for p in s.get("ports", []):
        key = str(p.get("service", "")).lower()
        port = p.get("port")
        if not port:
            continue
        bucket = None
        if key == "ssh":
            bucket = "ssh"
        elif key == "ftp":
            bucket = "ftp"
        elif key in ("smb", "microsoft-ds", "netbios-ssn"):
            bucket = "smb"
        if bucket and port not in seen_ports[bucket]:
            seen_ports[bucket].add(port)
            out[bucket].append(port)
    # Rutas HTTP ya vistas con 401 (piden autenticación) son candidatas a Basic Auth.
    seen_http = set()
    for wp in s.get("web_paths", []):
        if wp.get("status") != 401 or not wp.get("port"):
            continue
        key = (wp.get("port"), wp.get("path", "/"))
        if key in seen_http:
            continue
        seen_http.add(key)
        out["http_basic"].append({"port": wp.get("port"), "path": wp.get("path", "/")})
    return out


def _already_tried(s: dict, service: str, port: int, user: str, secret: str) -> bool:
    """
    True si YA se intentó esta combinación con un resultado concluyente
    (success/fail). Un intento "skipped" (porque sshpass/smbclient no
    estaban instalados en ese momento) NO cuenta como intentado: si el
    usuario instala la herramienta que faltaba y vuelve a lanzar la fase,
    debe poder probarse de verdad, no quedar bloqueada para siempre por un
    intento que en realidad nunca llegó a ejecutarse.
    """
    for a in s.get("access", []):
        if a.get("result") == "skipped":
            continue
        if (a.get("service"), a.get("port"), a.get("user"), a.get("secret")) == (service, port, user, secret):
            return True
    return False


def _record(s: dict, service: str, port: int, user: str, secret: str, source: str, method: str, result: str, evidence: str) -> None:
    s["access"].append({
        "service": service, "port": port, "user": user, "secret": secret,
        "secret_source": source, "method": method, "result": result,
        "evidence": evidence[:500],
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })


def _try_ssh(ip: str, port: int, user: str, secret: str) -> tuple[str, str]:
    if not tool_available("sshpass") or not tool_available("ssh"):
        return "skipped", "sshpass/ssh no disponibles en este entorno"
    marker = "__HOPRECON_ACCESS_OK__"
    cmd = (
        f"sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        f"-o ConnectTimeout=6 -o NumberOfPasswordPrompts=1 "
        # Fuerza a que el ÚNICO método de autenticación probado sea
        # password/keyboard-interactive (la contraseña que estamos
        # reutilizando). Sin esto, si la máquina desde la que corre
        # hoprecon tiene un agente SSH con claves propias cargadas (o una
        # identidad por defecto en ~/.ssh), un "success" podría deberse a
        # esa clave y no a la contraseña filtrada que se supone que
        # estamos verificando: sería un falso positivo que achaca el
        # acceso a la credencial equivocada.
        "-o PubkeyAuthentication=no -o IdentitiesOnly=yes -o GSSAPIAuthentication=no "
        "-o PreferredAuthentications=keyboard-interactive,password "
        f"-p {port} {quote(user + '@' + ip)} {quote('echo ' + marker)}"
    )
    res = run_command(cmd, timeout=15, env={"SSHPASS": secret})
    if res.returncode == 0 and marker in res.stdout:
        return "success", f"ssh {user}@{ip}:{port} -> {marker} recibido"
    return "fail", (res.stderr or res.stdout).strip()[:300]


def _try_ftp(ip: str, port: int, user: str, secret: str) -> tuple[str, str]:
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=8)
        ftp.login(user, secret)
        try:
            listing = ftp.nlst()
        except Exception:
            listing = []
        ftp.quit()
        return "success", f"login FTP OK, {len(listing)} entradas listadas"
    except Exception as e:
        return "fail", str(e)[:300]


def _try_smb(ip: str, port: int, user: str, secret: str) -> tuple[str, str]:
    if not tool_available("smbclient"):
        return "skipped", "smbclient no disponible en este entorno"
    cmd = f"smbclient -L {quote('//' + ip)} -U {quote(user)} -p {port}"
    res = run_command(cmd, timeout=15, env={"PASSWD": secret})
    text = res.stdout + res.stderr
    if "NT_STATUS_LOGON_FAILURE" in text or "NT_STATUS_ACCESS_DENIED" in text:
        return "fail", "credenciales rechazadas"
    if res.returncode == 0 and "Sharename" in text:
        return "success", "listado de shares obtenido con esas credenciales"
    return "fail", text.strip()[:300]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Desactiva el seguimiento automático de redirecciones para esta
    petición concreta. Por defecto, urllib SÍ sigue 3xx reenviando la
    misma cabecera `Authorization` al nuevo destino; si esa máquina
    redirige a otro host (incluso sin mala intención, un simple
    "http -> login externo"), estaríamos reenviando la contraseña
    reutilizada fuera del objetivo. Tratamos cualquier 3xx como "no
    confirmado" en vez de seguirlo a ciegas.
    """

    def redirect_request(self, *args, **kwargs):
        return None


def _http_target(ip: str, port: int, path: str) -> str:
    """Host de la URL, con corchetes si `ip` es una dirección IPv6 literal."""
    host = f"[{ip}]" if ":" in ip else ip
    scheme = "https" if port in (443, 8443) else "http"
    return f"{scheme}://{host}:{port}{path}"


def _try_http_basic(ip: str, port: int, path: str, user: str, secret: str) -> tuple[str, str]:
    url = _http_target(ip, port, path)
    token = base64.b64encode(f"{user}:{secret}".encode()).decode()
    req = urllib.request.Request(url, headers={"Authorization": f"Basic {token}"})
    try:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(
            _NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx)
        )
        with opener.open(req, timeout=8) as resp:
            if resp.status == 200:
                return "success", f"HTTP {resp.status} en {path} con Basic Auth"
            return "fail", f"HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return "fail", "401 (credenciales rechazadas)"
        if 300 <= e.code < 400:
            return "fail", f"HTTP {e.code} (redirección no seguida, revisa manualmente)"
        return "fail", f"HTTP {e.code}"
    except Exception as e:
        return "fail", str(e)[:300]


def _available_combos(targets: dict) -> list[tuple[str, int, str]]:
    """
    (service_label, port, method) realmente intentables ahora mismo: SOLO
    incluye ssh/smb si sus herramientas están instaladas. Usado tanto por
    run() como por has_pending_attempts(), para que el plan de
    classify.py nunca prometa un acceso que luego run() no puede ni
    siquiera intentar.
    """
    combos: list[tuple[str, int, str]] = []
    if targets["ssh"] and tool_available("sshpass") and tool_available("ssh"):
        combos += [("ssh", port, "ssh") for port in targets["ssh"]]
    if targets["smb"] and tool_available("smbclient"):
        combos += [("smb", port, "smb") for port in targets["smb"]]
    combos += [("ftp", port, "ftp") for port in targets["ftp"]]
    combos += [
        (f"http_basic:{entry['path']}", entry["port"], "http_basic")
        for entry in targets["http_basic"]
    ]
    return combos


def has_pending_attempts(s: dict) -> bool:
    """
    True si existe al menos una combinación (servicio, puerto, usuario,
    secreto) que esta fase podría probar DE VERDAD ahora mismo (con las
    herramientas disponibles) y que TODAVÍA no está en state["access"].
    La usa phases/classify.py para decidir si proponer "access_attempt"
    en el plan.
    """
    pairs = _credential_pairs(s)
    if not pairs:
        return False
    combos = _available_combos(_targets(s))
    if not combos:
        return False
    for user, secret, _source in pairs:
        for service_label, port, _method in combos:
            if not _already_tried(s, service_label, port, user, secret):
                return True
    return False


def run(ip: str, force: bool = False) -> dict:
    s = st.load(ip)
    pairs = _credential_pairs(s)
    targets = _targets(s)

    if not pairs:
        print("[access] no hay credenciales/usuarios candidatos descubiertos; nada que probar")
        return s
    if not any(targets[k] for k in ("ssh", "ftp", "smb")) and not targets["http_basic"]:
        print("[access] no hay servicios de autenticación (ssh/ftp/smb/http-basic) abiertos")
        return s

    # Disponibilidad de herramientas se comprueba UNA sola vez, no por cada
    # (credencial, puerto): si falta sshpass/smbclient, lo correcto es
    # excluir ese método de la lista de combos (y avisar una única vez),
    # no "gastar" presupuesto de max_attempts en intentos que nunca iban a
    # tocar la red, ni repetir el mismo aviso una vez por cada credencial.
    missing_tools: list[str] = []
    if targets["ssh"] and not (tool_available("sshpass") and tool_available("ssh")):
        missing_tools.append("sshpass/ssh (para probar SSH)")
    if targets["smb"] and not tool_available("smbclient"):
        missing_tools.append("smbclient (para probar SMB)")

    combos = _available_combos(targets)

    if missing_tools:
        # Se registra como finding (no solo print) para que quien lea
        # solo el report.md más tarde entienda por qué, por ejemplo, SSH
        # nunca se probó, en vez de asumir que ya se intentó y falló.
        print(f"[access] aviso: herramientas no disponibles, se omiten esos métodos: {', '.join(missing_tools)}")
        st.add_finding(
            s, "access",
            f"Fase access.py: algunos métodos no se probaron por faltar herramientas ({', '.join(missing_tools)})",
            detail="Instala la herramienta que falte y relanza `phases/access.py <ip>` para probarlos.",
            severity="medium",
        )

    if not combos:
        print("[access] ningún método probable disponible (herramientas ausentes o sin objetivos); nada que hacer")
        st.save(ip, s)
        return s

    max_attempts = _env_int("HOPRECON_ACCESS_MAX_ATTEMPTS", MAX_ATTEMPTS_DEFAULT)
    attempts_made = 0
    found_success = False

    label = "access"
    stop = False
    for user, secret, source in pairs:
        if stop:
            break
        for service_label, port, method in combos:
            if attempts_made >= max_attempts:
                print(f"[access] límite de {max_attempts} intentos alcanzado, paro aquí (ajustable con HOPRECON_ACCESS_MAX_ATTEMPTS)")
                stop = True
                break
            if not force and _already_tried(s, service_label, port, user, secret):
                continue
            attempts_made += 1

            if method == "ssh":
                result, evidence = _try_ssh(ip, port, user, secret)
            elif method == "ftp":
                result, evidence = _try_ftp(ip, port, user, secret)
            elif method == "smb":
                result, evidence = _try_smb(ip, port, user, secret)
            else:
                path = service_label.split(":", 1)[1]
                result, evidence = _try_http_basic(ip, port, path, user, secret)

            _record(s, service_label, port, user, secret, source, method, result, evidence)
            tag = {"success": "[OK]", "fail": "[--]", "skipped": "[??]"}.get(result, "[--]")
            print(f"[access] {tag} {method} {user}@{ip}:{port} ({secret[:3]}***) -> {result}")

            if result == "success":
                found_success = True
                st.add_finding(
                    s, label,
                    f"Acceso confirmado: {method} {user}@{ip}:{port} con credencial de {source}",
                    detail=evidence,
                    severity="critical",
                )
        st.save(ip, s)

    if found_success:
        print(f"[access] acceso confirmado. Revisa targets/{ip}/report.md, sección 'Accesos confirmados'.")
    else:
        print(f"[access] {attempts_made} intento(s), ninguno exitoso con las credenciales conocidas.")
    st.save(ip, s)
    return s


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Reutiliza credenciales ya descubiertas contra servicios ya detectados (ssh/ftp/smb/http-basic)"
    )
    parser.add_argument("ip", help="IP objetivo")
    parser.add_argument("--force", action="store_true", help="repite combinaciones ya probadas")
    args = parser.parse_args()
    run(args.ip, force=args.force)
