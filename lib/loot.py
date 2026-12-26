"""
Descarga acotada de ficheros encontrados en servicios anónimos (FTP, SMB
sin autenticación, etc.) y extracción segura de archivos comprimidos
(.tar, .tar.gz, .tgz, .zip) como el backup de OpenWRT de "Wifinetic".

Todo lo que se descarga aquí es, por definición, contenido no confiable
(viene de la máquina objetivo). Por eso:

  - Limitamos nº de ficheros, profundidad y tamaño total (evita rellenar
    el disco o quedarnos colgados con un FTP/SMB hostil o enorme).
  - La extracción de tar/zip valida cada miembro para evitar path
    traversal ("zip slip"/"tar slip"): ningún fichero puede escaparse del
    directorio de destino, ni como symlink ni como ruta absoluta/"../".
"""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

from lib import state as st

MAX_FILES = 300
MAX_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_FILE_BYTES = 20 * 1024 * 1024   # 20 MiB por fichero individual
# Límite de MIEMBROS por archivo comprimido, independiente del tamaño: una
# zip-bomb clásica (tipo "42.zip") no necesita pesar mucho para tener
# millones de entradas y agotar inodos/disco mucho antes que MAX_TOTAL_BYTES.
MAX_MEMBERS_PER_ARCHIVE = 2000
# Nº máximo de componentes de ruta de un miembro: una entrada con
# "a/a/a/.../a/f" (miles de niveles) puede fallar con ENAMETOOLONG o crear
# un árbol de directorios absurdo antes de que salte ningún otro límite.
MAX_MEMBER_PATH_PARTS = 25
ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".zip")


def loot_dir(ip: str, service: str) -> Path:
    d = st.target_dir(ip) / "loot" / service
    d.mkdir(parents=True, exist_ok=True)
    return d


def is_archive(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(ARCHIVE_SUFFIXES) or zipfile.is_zipfile(path) or _is_tar(path)


def _is_tar(path: Path) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except (OSError, tarfile.TarError):
        return False


def _safe_member_path(dest: Path, member_name: str) -> Path | None:
    """Resuelve `member_name` dentro de `dest` y rechaza cualquier escape.

    Cubre tanto "../../etc/passwd" como una ruta absoluta tipo "/etc/passwd"
    dentro del miembro: en ambos casos, tras unir y resolver, el resultado
    deja de estar bajo `dest` y se rechaza. También rechaza nombres
    sospechosamente profundos (ver MAX_MEMBER_PATH_PARTS).
    """
    if len(Path(member_name).parts) > MAX_MEMBER_PATH_PARTS:
        return None
    target = (dest / member_name).resolve()
    dest_resolved = dest.resolve()
    if dest_resolved not in target.parents and target != dest_resolved:
        return None
    return target


def extract_archive(
    path: Path,
    dest: Path,
    budget: "DownloadBudget | None" = None,
    max_members: int = MAX_MEMBERS_PER_ARCHIVE,
) -> list[Path]:
    """
    Extrae `path` (tar o zip) dentro de `dest`, de forma segura. Devuelve
    la lista de ficheros extraídos. No lanza si el archivo está corrupto
    o vacío; simplemente devuelve lo que haya podido extraer hasta ese
    punto.

    Acotada por dos límites independientes, para que una zip-bomb con
    pocos bytes pero millones de entradas (tipo "42.zip") no agote
    inodos/disco antes de que salte ningún límite de tamaño:
      - `max_members`: nº de entradas del archivo que se procesan como
        mucho (el resto se ignora, no se lanza error).
      - `budget`: si se pasa, comparte el mismo presupuesto de ficheros/
        bytes totales que la descarga por red (lib.exec_cmd / FTP/SMB).
    """
    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    members_seen = 0
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    members_seen += 1
                    if members_seen > max_members:
                        break
                    if budget is not None and not budget.allow(info.file_size):
                        break
                    safe = _safe_member_path(dest, info.filename)
                    if safe is None:
                        continue
                    safe.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, safe.open("wb") as out:
                        written = out.write(src.read(MAX_FILE_BYTES))
                    if budget is not None:
                        budget.record(written)
                    extracted.append(safe)
        elif _is_tar(path):
            with tarfile.open(path) as tf:
                for member in tf.getmembers():
                    if not (member.isfile() or member.isdir()):
                        # symlinks, device files, hardlinks, etc. -> nunca los seguimos
                        continue
                    members_seen += 1
                    if members_seen > max_members:
                        break
                    safe = _safe_member_path(dest, member.name)
                    if safe is None:
                        continue
                    if member.isdir():
                        safe.mkdir(parents=True, exist_ok=True)
                        continue
                    if budget is not None and not budget.allow(member.size):
                        break
                    safe.parent.mkdir(parents=True, exist_ok=True)
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    with safe.open("wb") as out:
                        written = out.write(fh.read(MAX_FILE_BYTES))
                    if budget is not None:
                        budget.record(written)
                    extracted.append(safe)
    except (OSError, zipfile.BadZipFile, tarfile.TarError):
        return extracted
    return extracted


def extract_archives_in(
    root: Path,
    max_depth: int = 2,
    budget: "DownloadBudget | None" = None,
) -> list[Path]:
    """
    Busca archivos comprimidos ya descargados bajo `root` y los extrae
    junto a sí mismos (p.ej. backup-OpenWrt-2023-07-26.tar ->
    backup-OpenWrt-2023-07-26.tar.extracted/). Repite hasta `max_depth`
    niveles por si un backup contiene otro backup dentro (p.ej. un .zip
    con un .tar.gz dentro, con otro .zip dentro...).

    Si se pasa `budget`, se comparte entre TODOS los archivos extraídos en
    esta llamada (y no solo dentro de cada uno por separado): así un
    backup con 50 sub-archivos pequeños no puede sumar, entre todos,
    muchísimo más que el presupuesto total de la descarga que los trajo.
    Si no se pasa, se crea uno nuevo solo para esta extracción.
    """
    if budget is None:
        budget = DownloadBudget()
    extracted_all: list[Path] = []
    frontier = [root]
    for _ in range(max_depth):
        if not budget.allow():
            break
        next_frontier: list[Path] = []
        for folder in frontier:
            if not folder.exists():
                continue
            for path in list(folder.rglob("*")):
                if not budget.allow():
                    break
                if not path.is_file() or not is_archive(path):
                    continue
                dest = path.parent / f"{path.name}.extracted"
                if dest.exists():
                    continue
                files = extract_archive(path, dest, budget=budget)
                if files:
                    extracted_all.extend(files)
                    next_frontier.append(dest)
        frontier = next_frontier
        if not frontier:
            break
    return extracted_all


class BudgetExceeded(Exception):
    pass


class DownloadBudget:
    """Límite compartido de nº de ficheros y bytes para una sesión de descarga."""

    def __init__(self, max_files: int = MAX_FILES, max_total_bytes: int = MAX_TOTAL_BYTES):
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.files = 0
        self.total_bytes = 0

    def allow(self, size_hint: int = 0) -> bool:
        if self.files >= self.max_files:
            return False
        if self.total_bytes + size_hint > self.max_total_bytes:
            return False
        return True

    def record(self, size: int) -> None:
        self.files += 1
        self.total_bytes += size
