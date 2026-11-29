"""Backup e restauração do estado do Manager: ``tsm-manager backup`` e ``restore``.

O arquivo é um ``tar`` sem compressão (PAX) com o estado sob ``<root>``::

    etc/  ssh/                      tudo
    tls/                            sem ca/ (a chave da CA fica só com o operador)
    manager/                        sem o banco ao vivo (com -wal/-shm), backups/ e logs/;
                                    o banco entra como cópia consistente (API de backup do
                                    SQLite, conferida com integrity_check) no mesmo caminho
    projects/<id>/history/          sem staging/, tmp/ e lock
    projects/<id>/shared/           tudo
    projects/<id>/workspaces/       só o diretório; o conteúdo com --with-workspaces
    config/manager.json             a config em uso (mesmo fora de <root>)
    manifest.json                   último membro: formato, server_id, esquema e, para cada
                                    entrada, tipo, dono, modo, mtime, tamanho e SHA-256

Ao lado, ``<nome>.tar.sha256`` no formato do ``sha256sum``. Só diretórios e arquivos
regulares entram; link, dispositivo ou FIFO no estado recusam o backup.

Consistência: os locks de todos os projetos são tomados antes da cópia do banco e soltos
depois de ``history/`` e ``shared/``; uma publicação nesse intervalo espera o lock (e, depois
do prazo, recebe ``busy`` e é repetida pelo Client com a mesma chave). Os workspaces são
copiados sem lock: o Mutagen escreve neles a qualquer momento, e o hash vale para o conteúdo
lido. Os hashes são calculados durante a escrita, numa só leitura de cada arquivo; por isso o
manifesto é o último membro.

O backup vai para ``<root>/backups/`` (só root em POSIX): temporário ``.partial``, ``fsync``,
``rename`` e o ``.sha256`` por último. ``--keep N`` apaga, depois de um backup bem-sucedido,
os mais antigos além de N (só os nomes do padrão).

A restauração só grava num ``<root>`` vazio (ou inexistente) e com a config de destino
ausente, e só depois de conferir tudo: ``.sha256``, cada membro contra o manifesto (tipo,
tamanho, SHA-256), caminhos, config (mesmo ``root`` do destino) e versão do esquema. A
extração é própria, guiada pelo manifesto (o filtro ``data`` do ``tarfile`` descarta os
donos), num temporário ``<root>/.tsm-restore-<id>/`` movido para o lugar no fim.

Em POSIX os dois rodam como root (a chave de host é ``root 0600``; a restauração aplica os
donos); o banco aberto por root mantém o dono de ``-wal``/``-shm`` (comportamento do SQLite).
No Windows (testes), sem donos.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import tarfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from tsm_common.fsutil import LockTimeout, file_lock
from tsm_manager import __version__
from tsm_manager.config import ManagerConfig, ManagerConfigError, parse_manager_config
from tsm_manager.layout import ProjectLayout

FORMAT = 1
MANIFEST = "manifest.json"
CONFIG_MEMBER = "config/manager.json"
ROOTS = ("etc", "manager", "projects", "ssh", "tls")
BACKUP_DIR = "backups"
RESTORE_PREFIX = ".tsm-restore-"
NAME_RE = re.compile(r"tsm-backup-\d{8}T\d{6}Z-[0-9a-f]{8}\.tar")
HISTORY_SKIP = ("staging", "tmp", "lock")
LOCK_TIMEOUT = 30.0
SPACE_MARGIN = 1.10
CHUNK = 1 << 20
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_HEX64 = re.compile(r"[0-9a-f]{64}")


class BackupError(Exception):
    """Recusa ou falha de ``backup``/``restore``, com o código de saída."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------- entradas e donos


@dataclass(frozen=True)
class Entry:
    path: str
    type: str  # "dir" | "file"
    mode: int
    uid: int | None
    gid: int | None
    mtime_ns: int
    size: int = 0
    sha256: str | None = None

    def to_json(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.path, "type": self.type, "mode": self.mode,
                             "uid": self.uid, "gid": self.gid, "mtime_ns": self.mtime_ns}
        if self.type == "file":
            d.update(size=self.size, sha256=self.sha256)
        return d

    @classmethod
    def from_json(cls, d: Any) -> Entry:
        if not isinstance(d, dict):
            raise BackupError(EXIT_REFUSED, "manifesto: entrada inválida")
        kind = d.get("type")
        path = d.get("path")
        if kind not in ("dir", "file") or not isinstance(path, str):
            raise BackupError(EXIT_REFUSED, f"manifesto: entrada inválida: {path!r}")
        mode, mtime = d.get("mode"), d.get("mtime_ns")
        uid, gid = d.get("uid"), d.get("gid")
        ok = (_is_int(mode) and 0 <= mode <= 0o7777 and _is_int(mtime)
              and all(v is None or (_is_int(v) and v >= 0) for v in (uid, gid)))
        size, sha = d.get("size", 0), d.get("sha256")
        if kind == "file":
            ok = ok and _is_int(size) and size >= 0 and isinstance(sha, str) \
                and bool(_HEX64.fullmatch(sha))
        if not ok:
            raise BackupError(EXIT_REFUSED, f"manifesto: entrada inválida: {path!r}")
        return cls(path, kind, mode, uid, gid, mtime, size if kind == "file" else 0,
                   sha if kind == "file" else None)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class Platform:
    """Donos e privilégio (POSIX); no Windows não há donos a gravar nem a aplicar."""

    posix: bool = os.name == "posix"

    def is_root(self) -> bool:
        return not self.posix or os.geteuid() == 0

    def owner(self, st: os.stat_result) -> tuple[int | None, int | None]:
        return (st.st_uid, st.st_gid) if self.posix else (None, None)

    def apply(self, path: Path, entry: Entry) -> None:
        if self.posix and entry.uid is not None and entry.gid is not None:
            os.chown(path, entry.uid, entry.gid, follow_symlinks=False)
        if self.posix or entry.type == "file":
            os.chmod(path, entry.mode)
        os.utime(path, ns=(entry.mtime_ns, entry.mtime_ns))

    def private_file(self, path: Path) -> None:
        """Arquivo do backup: ``root:root 0600``."""
        if self.posix:
            os.chown(path, 0, 0, follow_symlinks=False)
        os.chmod(path, 0o600)

    def private_dir(self, path: Path) -> None:
        if self.posix:
            os.chown(path, 0, 0, follow_symlinks=False)
            os.chmod(path, 0o700)


def safe_rel(name: str, *, posix: bool = os.name == "posix") -> str:
    """Caminho relativo do arquivo, sem ``..``, absoluto, ``\\`` nem NUL (``:`` no Windows)."""
    bad = (not name or name.startswith("/") or "\\" in name or "\0" in name
           or (not posix and ":" in name))
    parts = name.split("/")
    if bad or any(p in ("", ".", "..") for p in parts):
        raise BackupError(EXIT_REFUSED, f"caminho recusado no arquivo: {name!r}")
    return name


def _entry_of(rel: str, st: os.stat_result, platform: Platform) -> Entry:
    uid, gid = platform.owner(st)
    kind = "dir" if stat.S_ISDIR(st.st_mode) else "file"
    return Entry(rel, kind, stat.S_IMODE(st.st_mode), uid, gid, st.st_mtime_ns,
                 st.st_size if kind == "file" else 0)


def _walk(root: Path, rel: str, platform: Platform,
          skip: Callable[[str], bool] = lambda _r: False, *, children: bool = True,
          ) -> Iterator[tuple[Entry, Path]]:
    """``rel`` e o que está abaixo dele (diretório antes do conteúdo), sem seguir links."""
    path = root / rel
    st = os.lstat(path)
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        raise BackupError(EXIT_REFUSED, f"entrada não suportada (só diretórios e arquivos "
                                        f"regulares): {path}")
    safe_rel(rel)
    yield _entry_of(rel, st, platform), path
    if stat.S_ISDIR(st.st_mode) and children:
        for name in sorted(os.listdir(path)):
            child = f"{rel}/{name}"
            if not skip(child):
                yield from _walk(root, child, platform, skip)


# --------------------------------------------------------------------------- backup


@dataclass
class BackupReport:
    path: Path
    size: int
    entries: int
    sha256: str
    lock_s: float
    total_s: float
    with_workspaces: bool
    removed: list[str] = field(default_factory=list)


class _HashReader:
    def __init__(self, f: BinaryIO) -> None:
        self.f = f
        self.h = hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        data = self.f.read(n)
        self.h.update(data)
        return data


class _Writer:
    """Escreve os membros no ``tar`` e guarda as entradas do manifesto."""

    def __init__(self, tar: tarfile.TarFile, platform: Platform) -> None:
        self.tar = tar
        self.platform = platform
        self.entries: list[Entry] = []

    def add(self, entry: Entry, path: Path, *, keep_meta: bool = False) -> None:
        """Diretório ou arquivo; o tamanho vem do arquivo aberto. Com ``keep_meta``, dono,
        modo e mtime vêm de ``entry`` (cópia do banco com os dados do banco ao vivo)."""
        if entry.type == "dir":
            self.tar.addfile(_tarinfo(entry))
            self.entries.append(entry)
            return
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise BackupError(EXIT_REFUSED, f"entrada não suportada: {path}")
            if keep_meta:
                entry = Entry(entry.path, "file", entry.mode, entry.uid, entry.gid,
                              entry.mtime_ns, st.st_size)
            else:
                entry = _entry_of(entry.path, st, self.platform)
            reader = _HashReader(f)
            self.tar.addfile(_tarinfo(entry), reader)
        self.entries.append(Entry(entry.path, "file", entry.mode, entry.uid, entry.gid,
                                  entry.mtime_ns, entry.size, reader.h.hexdigest()))

    def add_bytes(self, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size, info.mode, info.mtime = len(data), 0o600, int(time.time())
        self.tar.addfile(info, io.BytesIO(data))


def _tarinfo(entry: Entry) -> tarfile.TarInfo:
    info = tarfile.TarInfo(entry.path)
    info.type = tarfile.DIRTYPE if entry.type == "dir" else tarfile.REGTYPE
    info.mode = entry.mode
    info.uid, info.gid = entry.uid or 0, entry.gid or 0
    info.mtime = entry.mtime_ns // 1_000_000_000
    info.size = entry.size
    return info


@dataclass(frozen=True)
class _Plan:
    """O que entra no arquivo, conferido antes de tomar os locks."""

    root: Path
    db_rel: str
    projects: tuple[str, ...]
    estimate: int


def _db_rel(cfg: ManagerConfig) -> str:
    rel = cfg.database.resolve().relative_to(cfg.root.resolve()).as_posix()
    if not rel.startswith("manager/"):
        raise BackupError(EXIT_REFUSED, f"config.database fora de manager/: {rel}")
    return rel


def _manager_skip(cfg: ManagerConfig, db_rel: str) -> Callable[[str], bool]:
    backups = cfg.backups.resolve().relative_to(cfg.root.resolve()).as_posix()
    live = {db_rel, f"{db_rel}-wal", f"{db_rel}-shm", f"{db_rel}-journal"}
    return lambda r: r in live or r in (backups, "manager/logs")


def _history_skip(pid: str) -> Callable[[str], bool]:
    skipped = {f"projects/{pid}/history/{n}" for n in HISTORY_SKIP}
    return lambda r: r in skipped


def _tls_skip(r: str) -> bool:
    return r == "tls/ca"


def _project_ids(cfg: ManagerConfig) -> tuple[str, ...]:
    return tuple(sorted(pid for pid in cfg.projects
                        if ProjectLayout(cfg.root, pid).history.is_dir()))


def _plan(cfg: ManagerConfig, with_workspaces: bool, platform: Platform) -> _Plan:
    root = cfg.root
    db_rel = _db_rel(cfg)
    if not cfg.database.is_file():
        raise BackupError(EXIT_REFUSED, f"banco ausente: {cfg.database}; rode "
                                        "'tsm-manager migrate'")
    projects = _project_ids(cfg)
    for pid in projects:
        lock = ProjectLayout(root, pid).lock
        if not lock.is_file():
            raise BackupError(EXIT_REFUSED, f"lock do projeto ausente: {lock}")
    total = cfg.database.stat().st_size
    for entry, _p in _all_entries(cfg, db_rel, projects, with_workspaces, platform):
        total += entry.size
    return _Plan(root, db_rel, projects, total)


def _locked_entries(cfg: ManagerConfig, projects: Sequence[str], platform: Platform,
                    ) -> Iterator[tuple[Entry, Path]]:
    root = cfg.root
    yield from _walk(root, "projects", platform, children=False)
    for pid in projects:
        base = f"projects/{pid}"
        yield from _walk(root, base, platform, children=False)
        yield from _walk(root, f"{base}/history", platform, _history_skip(pid))
        for sub in ("shared", "workspaces"):
            if (root / base / sub).is_dir():
                yield from _walk(root, f"{base}/{sub}", platform, children=sub == "shared")


def _free_entries(cfg: ManagerConfig, db_rel: str, projects: Sequence[str],
                  with_workspaces: bool, platform: Platform) -> Iterator[tuple[Entry, Path]]:
    root = cfg.root
    for top in ("etc", "ssh", "tls"):
        if (root / top).is_dir():
            yield from _walk(root, top, platform, _tls_skip if top == "tls" else
                             (lambda _r: False))
    yield from _walk(root, "manager", platform, _manager_skip(cfg, db_rel))
    if with_workspaces:
        for pid in projects:
            ws = f"projects/{pid}/workspaces"
            if (root / ws).is_dir():
                for name in sorted(os.listdir(root / ws)):
                    yield from _walk(root, f"{ws}/{name}", platform)


def _all_entries(cfg, db_rel, projects, with_workspaces, platform):
    yield from _locked_entries(cfg, projects, platform)
    yield from _free_entries(cfg, db_rel, projects, with_workspaces, platform)


@contextlib.contextmanager
def _project_locks(cfg: ManagerConfig, projects: Sequence[str],
                   timeout: float) -> Iterator[None]:
    with contextlib.ExitStack() as stack:
        for pid in projects:
            try:
                stack.enter_context(file_lock(ProjectLayout(cfg.root, pid).lock,
                                              timeout=timeout))
            except LockTimeout as exc:
                raise BackupError(EXIT_REFUSED, f"projeto ocupado: {pid}; repita depois"
                                  ) from exc
        yield


def _snapshot(db_path: Path, target: Path) -> tuple[str, int]:
    """Cópia consistente do banco; devolve ``server_id`` e a versão do esquema."""
    src = sqlite3.connect(f"file:{db_path.as_posix()}?mode=rw", uri=True, timeout=30)
    try:
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    conn = sqlite3.connect(target)
    try:
        check = conn.execute("PRAGMA integrity_check").fetchall()
        if check != [("ok",)]:
            raise BackupError(EXIT_REFUSED, f"banco com problema de integridade: {check[:3]}")
        row = conn.execute("SELECT value FROM meta WHERE key = 'server_id'").fetchone()
        schema = conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
    except sqlite3.DatabaseError as exc:
        raise BackupError(EXIT_REFUSED, f"banco ilegível: {exc}") from exc
    finally:
        conn.close()
    if row is None:
        raise BackupError(EXIT_REFUSED, "banco sem server_id; rode 'tsm-manager migrate'")
    return str(row[0]), int(schema)


def _utc_stamp(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def backup_dir(cfg: ManagerConfig) -> Path:
    return cfg.root / BACKUP_DIR


def _ensure_backup_dir(cfg: ManagerConfig, platform: Platform) -> Path:
    d = backup_dir(cfg)
    st = os.lstat(d) if os.path.lexists(d) else None
    if st is not None and not stat.S_ISDIR(st.st_mode):
        raise BackupError(EXIT_REFUSED, f"{d} existe e não é diretório")
    if st is None:
        d.mkdir(mode=0o700)
    platform.private_dir(d)
    return d


def _clean_leftovers(d: Path) -> None:
    for p in d.iterdir():
        if p.name.endswith(".partial") or p.name.startswith(".work-"):
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p, ignore_errors=True)
            else:
                p.unlink(missing_ok=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def retention(d: Path, keep: int) -> list[str]:
    """Apaga os backups mais antigos além de ``keep`` (só os nomes do padrão)."""
    names = sorted(p.name for p in d.iterdir() if NAME_RE.fullmatch(p.name) and p.is_file())
    removed = names[:-keep] if keep > 0 else []
    for name in removed:
        (d / name).unlink()
        (d / f"{name}.sha256").unlink(missing_ok=True)
    return removed


def backup(cfg: ManagerConfig, *, with_workspaces: bool = False, keep: int | None = None,
           platform: Platform | None = None, now: Callable[[], datetime] | None = None,
           lock_timeout: float = LOCK_TIMEOUT,
           audit: Callable[[ManagerConfig, dict[str, Any]], None] | None = None,
           ) -> BackupReport:
    platform = platform or Platform()
    now = now or (lambda: datetime.now(UTC))
    if keep is not None and keep < 1:
        raise BackupError(EXIT_USAGE, "--keep precisa ser ≥ 1")
    if not platform.is_root():
        raise BackupError(EXIT_USAGE, "backup precisa rodar como root (no contêiner: "
                                      "docker exec -u root)")
    started = time.monotonic()
    plan = _plan(cfg, with_workspaces, platform)
    d = _ensure_backup_dir(cfg, platform)
    with file_lock(d / ".lock", timeout=lock_timeout):
        _clean_leftovers(d)
        free = shutil.disk_usage(d).free
        if free < plan.estimate * SPACE_MARGIN:
            raise BackupError(EXIT_REFUSED, f"espaço insuficiente em {d}: livre {free} bytes, "
                                            f"necessário ~{int(plan.estimate * SPACE_MARGIN)}")
        work = d / f".work-{secrets.token_hex(6)}"
        work.mkdir(mode=0o700)
        try:
            report = _write_archive(cfg, plan, d, work, with_workspaces, platform, now(),
                                    lock_timeout, started)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if keep is not None:
            report.removed = retention(d, keep)
    report.total_s = time.monotonic() - started
    (audit or _audit)(cfg, {"name": report.path.name, "sha256": report.sha256,
                            "size": report.size, "with_workspaces": with_workspaces})
    return report


def _write_archive(cfg: ManagerConfig, plan: _Plan, d: Path, work: Path,
                   with_workspaces: bool, platform: Platform, moment: datetime,
                   lock_timeout: float, started: float) -> BackupReport:
    snap = work / "manager.db"
    partial = d / f".{secrets.token_hex(6)}.partial"
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    with os.fdopen(fd, "wb") as raw:
        platform.private_file(partial)
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            w = _Writer(tar, platform)
            lock_start = time.monotonic()
            with _project_locks(cfg, plan.projects, lock_timeout):
                server_id, schema = _snapshot(cfg.database, snap)
                for entry, path in _locked_entries(cfg, plan.projects, platform):
                    w.add(entry, path)
            lock_s = time.monotonic() - lock_start
            for entry, path in _free_entries(cfg, plan.db_rel, plan.projects,
                                             with_workspaces, platform):
                w.add(entry, path)
            db_st = os.lstat(cfg.database)
            w.add(_entry_of(plan.db_rel, db_st, platform), snap, keep_meta=True)
            cfg_bytes = cfg.path.read_bytes()
            cfg_st = os.stat(cfg.path)
            cuid, cgid = platform.owner(cfg_st)
            in_root = _rel_in_root(cfg.path, cfg.root)
            w.add_bytes(CONFIG_MEMBER, cfg_bytes)
            manifest = {
                "format": FORMAT, "created_at": moment.astimezone(UTC).isoformat(
                    timespec="seconds").replace("+00:00", "Z"),
                "server_id": server_id, "schema": schema, "manager_version": __version__,
                "with_workspaces": with_workspaces, "database": plan.db_rel,
                "config": {"in_root": in_root, "size": len(cfg_bytes),
                           "sha256": hashlib.sha256(cfg_bytes).hexdigest(),
                           "mode": stat.S_IMODE(cfg_st.st_mode), "uid": cuid, "gid": cgid},
                "entries": [e.to_json() for e in w.entries],
            }
            w.add_bytes(MANIFEST, json.dumps(manifest, ensure_ascii=False,
                                             indent=1).encode("utf-8"))
        raw.flush()
        os.fsync(raw.fileno())
    name = f"tsm-backup-{_utc_stamp(moment)}-{server_id.replace('-', '')[:8]}.tar"
    final = d / name
    if final.exists():
        partial.unlink(missing_ok=True)
        raise BackupError(EXIT_REFUSED, f"já existe: {final}")
    os.replace(partial, final)
    digest = _sha256_file(final)
    side_tmp = d / f".{secrets.token_hex(6)}.partial"
    fd = os.open(side_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(f"{digest}  {name}\n".encode("ascii"))
        out.flush()
        os.fsync(out.fileno())
    platform.private_file(side_tmp)
    os.replace(side_tmp, d / f"{name}.sha256")
    return BackupReport(final, final.stat().st_size, len(w.entries), digest, lock_s,
                        time.monotonic() - started, with_workspaces)


def _rel_in_root(path: Path, root: Path) -> str | None:
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
    return rel


def _audit(cfg: ManagerConfig, fields: dict[str, Any]) -> None:
    from tsm_manager.db import Database, ts, utcnow

    db = Database(cfg.database)
    try:
        with db.transaction() as conn:
            conn.execute("INSERT INTO audit_logs (at, event, project_id, actor_user, "
                         "actor_device, fields) VALUES (?, 'backup_created', NULL, NULL, "
                         "NULL, ?)", (ts(utcnow()), json.dumps(fields, ensure_ascii=False,
                                                                 sort_keys=True)))
    finally:
        db.close()


# --------------------------------------------------------------------------- restore


@dataclass(frozen=True)
class Manifest:
    created_at: str
    server_id: str
    schema: int
    manager_version: str
    with_workspaces: bool
    database: str
    config: dict[str, Any]
    entries: tuple[Entry, ...]

    @classmethod
    def parse(cls, raw: bytes) -> Manifest:
        try:
            d = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError(EXIT_REFUSED, f"manifesto ilegível: {exc}") from exc
        if not isinstance(d, dict) or d.get("format") != FORMAT:
            got = d.get("format") if isinstance(d, dict) else None
            raise BackupError(EXIT_REFUSED, f"formato de backup desconhecido: {got!r}")
        cfg = d.get("config")
        ok = (isinstance(d.get("server_id"), str) and _is_int(d.get("schema"))
              and isinstance(d.get("created_at"), str) and isinstance(d.get("database"), str)
              and isinstance(d.get("with_workspaces"), bool) and isinstance(cfg, dict)
              and isinstance(d.get("entries"), list)
              and isinstance(cfg.get("sha256"), str) and _is_int(cfg.get("size"))
              and _is_int(cfg.get("mode")) and (cfg.get("in_root") is None
                                                or isinstance(cfg.get("in_root"), str)))
        if not ok:
            raise BackupError(EXIT_REFUSED, "manifesto incompleto")
        entries = tuple(Entry.from_json(e) for e in d["entries"])
        return cls(d["created_at"], d["server_id"], d["schema"],
                   str(d.get("manager_version", "")), d["with_workspaces"], d["database"],
                   cfg, entries)


@dataclass
class RestoreReport:
    manifest: Manifest
    root: Path
    config: Path
    latest_schema: int
    restored: bool


def _read_sidecar(archive: Path) -> str:
    side = archive.with_name(archive.name + ".sha256")
    try:
        text = side.read_text("ascii").strip()
    except FileNotFoundError as exc:
        raise BackupError(EXIT_REFUSED, f"{side.name} ausente ao lado do arquivo") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise BackupError(EXIT_REFUSED, f"{side.name} ilegível: {exc}") from exc
    digest = text.split()[0] if text else ""
    if not _HEX64.fullmatch(digest):
        raise BackupError(EXIT_REFUSED, f"{side.name} sem um SHA-256 válido")
    return digest


def _check_paths(manifest: Manifest, posix: bool) -> None:
    dirs: set[str] = set()
    seen: set[str] = set()
    for e in manifest.entries:
        safe_rel(e.path, posix=posix)
        top = e.path.split("/", 1)[0]
        if top not in ROOTS or e.path == "tls/ca" or e.path.startswith("tls/ca/"):
            raise BackupError(EXIT_REFUSED, f"caminho fora do estado restaurável: {e.path}")
        if e.path in seen:
            raise BackupError(EXIT_REFUSED, f"entrada repetida no manifesto: {e.path}")
        seen.add(e.path)
        parent = e.path.rsplit("/", 1)[0] if "/" in e.path else None
        if parent is not None and parent not in dirs:
            raise BackupError(EXIT_REFUSED, f"entrada sem o diretório antes: {e.path}")
        if e.type == "dir":
            dirs.add(e.path)
    if manifest.database not in {e.path for e in manifest.entries if e.type == "file"}:
        raise BackupError(EXIT_REFUSED, f"banco ausente do arquivo: {manifest.database}")


def _scan(archive: Path, posix: bool) -> tuple[Manifest, bytes]:
    """Lê o arquivo inteiro e confere cada membro contra o manifesto (último membro)."""
    observed: dict[str, tuple[str, int, str | None]] = {}
    order: list[str] = []
    cfg_bytes: bytes | None = None
    manifest_raw: bytes | None = None
    try:
        with tarfile.open(archive, mode="r:") as tar:
            for m in tar:
                if manifest_raw is not None:
                    raise BackupError(EXIT_REFUSED, f"membro depois do manifesto: {m.name}")
                if m.name in observed or (m.name == CONFIG_MEMBER and cfg_bytes is not None):
                    raise BackupError(EXIT_REFUSED, f"membro repetido: {m.name}")
                if m.isdir():
                    observed[safe_rel(m.name, posix=posix)] = ("dir", 0, None)
                    order.append(m.name)
                    continue
                if not m.isreg():
                    raise BackupError(EXIT_REFUSED, f"membro não suportado (só diretórios e "
                                                    f"arquivos): {m.name}")
                f = tar.extractfile(m)
                assert f is not None
                if m.name in (MANIFEST, CONFIG_MEMBER):
                    data = f.read()
                    if m.name == MANIFEST:
                        manifest_raw = data
                    else:
                        cfg_bytes = data
                    continue
                h = hashlib.sha256()
                for chunk in iter(lambda: f.read(CHUNK), b""):
                    h.update(chunk)
                observed[safe_rel(m.name, posix=posix)] = ("file", m.size, h.hexdigest())
                order.append(m.name)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BackupError(EXIT_REFUSED, f"arquivo ilegível ou truncado: {exc}") from exc
    if manifest_raw is None:
        raise BackupError(EXIT_REFUSED, "manifesto ausente (arquivo truncado?)")
    if cfg_bytes is None:
        raise BackupError(EXIT_REFUSED, f"{CONFIG_MEMBER} ausente do arquivo")
    manifest = Manifest.parse(manifest_raw)
    expected = {e.path: e for e in manifest.entries}
    if [e.path for e in manifest.entries] != order:
        missing = sorted(expected.keys() - observed.keys())
        extra = sorted(observed.keys() - expected.keys())
        detail = (f"faltando: {missing[:3]}" if missing else
                  f"fora do manifesto: {extra[:3]}" if extra else "ordem diferente")
        raise BackupError(EXIT_REFUSED, f"membros não conferem com o manifesto ({detail})")
    for path, (kind, size, digest) in observed.items():
        e = expected[path]
        if e.type != kind or (kind == "file" and (e.size != size or e.sha256 != digest)):
            raise BackupError(EXIT_REFUSED, f"conteúdo não confere com o manifesto: {path}")
    cfg = manifest.config
    if hashlib.sha256(cfg_bytes).hexdigest() != cfg["sha256"] or len(cfg_bytes) != cfg["size"]:
        raise BackupError(EXIT_REFUSED, f"{CONFIG_MEMBER} não confere com o manifesto")
    _check_paths(manifest, posix)
    return manifest, cfg_bytes


def _latest_schema() -> int:
    from tsm_manager.db.migrate import packaged_migrations

    return len(packaged_migrations())


def _check_target(manifest: Manifest, cfg_bytes: bytes, config_dest: Path) -> Path:
    try:
        data = json.loads(cfg_bytes.decode("utf-8"))
        cfg = parse_manager_config(config_dest, data)
    except (UnicodeDecodeError, json.JSONDecodeError, ManagerConfigError) as exc:
        raise BackupError(EXIT_REFUSED, f"config do arquivo inválida para {config_dest}: "
                                        f"{exc}") from exc
    root = cfg.root
    rel_db = _rel_in_root(cfg.database, root)
    if rel_db != manifest.database:
        raise BackupError(EXIT_REFUSED, f"banco da config ({rel_db}) difere do arquivo "
                                        f"({manifest.database})")
    in_root = _rel_in_root(config_dest, root)
    if in_root != manifest.config.get("in_root"):
        raise BackupError(EXIT_REFUSED, f"--config {config_dest}: no backup, a config estava "
                                        f"em {manifest.config.get('in_root') or 'fora de root'}")
    if os.path.lexists(root):  # antes da config: com ela dentro de root, explica mais
        if not root.is_dir() or root.is_symlink():
            raise BackupError(EXIT_REFUSED, f"{root} existe e não é diretório")
        if any(root.iterdir()):
            raise BackupError(EXIT_REFUSED, f"{root} não está vazio; a restauração só grava "
                                            "num diretório vazio")
    if os.path.lexists(config_dest):
        raise BackupError(EXIT_REFUSED, f"--config já existe: {config_dest}")
    latest = _latest_schema()
    if manifest.schema > latest:
        raise BackupError(EXIT_REFUSED, f"backup com esquema {manifest.schema}, mais novo que "
                                        f"este Manager (conhece até {latest}); não há downgrade")
    return root


def restore(archive: str | os.PathLike[str], config_dest: str | os.PathLike[str], *,
            check_only: bool = False, platform: Platform | None = None) -> RestoreReport:
    platform = platform or Platform()
    archive, config_dest = Path(archive), Path(config_dest).resolve()
    if not check_only and not platform.is_root():
        raise BackupError(EXIT_USAGE, "restore precisa rodar como root (aplica os donos)")
    if not archive.is_file():
        raise BackupError(EXIT_REFUSED, f"arquivo não encontrado: {archive}")
    digest = _read_sidecar(archive)
    if _sha256_file(archive) != digest:
        raise BackupError(EXIT_REFUSED, f"SHA-256 de {archive.name} não confere com o .sha256")
    manifest, cfg_bytes = _scan(archive, platform.posix)
    root = _check_target(manifest, cfg_bytes, config_dest)
    report = RestoreReport(manifest, root, config_dest, _latest_schema(), False)
    if check_only:
        return report
    _extract(archive, manifest, cfg_bytes, root, config_dest, platform)
    report.restored = True
    return report


def _extract(archive: Path, manifest: Manifest, cfg_bytes: bytes, root: Path,
             config_dest: Path, platform: Platform) -> None:
    root.mkdir(parents=True, exist_ok=True)
    staging = root / f"{RESTORE_PREFIX}{secrets.token_hex(6)}"
    staging.mkdir(mode=0o700)
    entries = {e.path: e for e in manifest.entries}
    moved: list[str] = []
    try:
        with tarfile.open(archive, mode="r:") as tar:
            for m in tar:
                if m.name in (MANIFEST, CONFIG_MEMBER):
                    continue
                e = entries[m.name]
                target = staging.joinpath(*e.path.split("/"))
                if e.type == "dir":
                    os.mkdir(target, 0o700)
                    continue
                f = tar.extractfile(m)
                assert f is not None
                _write_checked(target, f, e)
                platform.apply(target, e)
        for e in reversed(manifest.entries):
            if e.type == "dir":
                platform.apply(staging.joinpath(*e.path.split("/")), e)
        for top in [e.path for e in manifest.entries if "/" not in e.path]:
            os.rename(staging / top, root / top)
            moved.append(top)
        staging.rmdir()
        _place_config(cfg_bytes, manifest, config_dest, platform)
    except BackupError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except (OSError, tarfile.TarError) as exc:
        shutil.rmtree(staging, ignore_errors=True)
        state = (f"; já movidos para {root}: {', '.join(moved)} — esvazie {root} antes de "
                 "repetir") if moved else ""
        raise BackupError(EXIT_FAIL, f"restauração falhou: {exc}{state}") from exc


def _write_checked(target: Path, f: BinaryIO, e: Entry) -> None:
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY,
                 0o600)
    h = hashlib.sha256()
    with os.fdopen(fd, "wb") as out:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    if h.hexdigest() != e.sha256:
        raise BackupError(EXIT_REFUSED, f"conteúdo mudou durante a restauração: {e.path}")


def _place_config(cfg_bytes: bytes, manifest: Manifest, dest: Path,
                  platform: Platform) -> None:
    if dest.exists():
        if dest.read_bytes() != cfg_bytes:
            raise BackupError(EXIT_FAIL, f"config restaurada em {dest} difere da do backup")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(cfg_bytes)
    c = manifest.config
    platform.apply(dest, Entry("config", "file", c["mode"], c.get("uid"), c.get("gid"),
                               time.time_ns(), len(cfg_bytes), c["sha256"]))
