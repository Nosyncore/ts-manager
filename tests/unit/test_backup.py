"""Backup e restauração do estado do Manager (``tsm_manager.backup``), com estado em disco.

O estado é montado à mão (banco real pelas migrations, Git interno só com arquivos); donos
e privilégio vêm de uma plataforma falsa, para conferir o que iria para o ``chown`` também
no Windows.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import tarfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tsm_common.fsutil import file_lock
from tsm_manager import backup as bk
from tsm_manager.config import load_manager_config
from tsm_manager.db import Database, server_id, upgrade

WS = "projects/demo/workspaces/tsm-d-0123456789ab"
MOMENT = datetime(2026, 11, 29, 4, 0, 0, tzinfo=UTC)


class FakePlatform(bk.Platform):
    """Root, com donos inventados por caminho e as aplicações registradas."""

    def __init__(self, root: Path, *, is_root: bool = True) -> None:
        super().__init__(posix=True)
        self.root = root
        self._root_user = is_root
        self.applied: dict[str, tuple[int | None, int | None, int]] = {}

    def is_root(self) -> bool:
        return self._root_user

    def owner(self, st: os.stat_result) -> tuple[int | None, int | None]:
        return st.st_size % 7 + 19000, 19000  # qualquer valor estável, diferente de 0

    def apply(self, path: Path, entry: bk.Entry) -> None:
        self.applied[entry.path] = (entry.uid, entry.gid, entry.mode)
        os.utime(path, ns=(entry.mtime_ns, entry.mtime_ns))

    def private_file(self, path: Path) -> None:
        pass

    def private_dir(self, path: Path) -> None:
        pass


def _write(p: Path, data: bytes | str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode() if isinstance(data, str) else data)


def make_state(tmp: Path, *, config_in_root: bool = True) -> Path:
    root = tmp / "srv"
    cfg = (root / "etc" / "manager.json") if config_in_root else (tmp / "cfg" / "manager.json")
    _write(cfg, json.dumps({
        "version": 2, "root": str(root), "shared_group": "tsm-readers",
        "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
        "projects": [{"id": "demo"}, {"id": "vazio"}]}))
    db = Database(root / "manager" / "manager.db")
    upgrade(db)
    db.close()
    h = root / "projects" / "demo" / "history"
    _write(h / "repo.git" / "HEAD", "ref: refs/heads/main\n")
    _write(h / "repo.git" / "objects" / "ab" / "cdef", b"\x00obj")
    _write(h / "git-global.cfg", "[core]\n")
    (h / "journal").mkdir()
    _write(h / "staging" / "x", "temporário")
    _write(h / "tmp" / "y", "temporário")
    _write(h / "lock", "")
    _write(root / "projects" / "demo" / "shared" / "data" / "a.lua", "a = 1\n")
    _write(root / "projects" / "demo" / "shared" / ".tsm" / "revision.json", "{}")
    _write(root / WS / "tree" / "data" / "a.lua", "a = 2\n")
    _write(root / "ssh" / "ssh_host_ed25519_key", "chave de host (teste)")
    _write(root / "ssh" / "ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA teste")
    for name in ("ca.crt", "server.crt", "server.key"):
        _write(root / "tls" / name, name)
    _write(root / "tls" / "ca" / "ca.key", "chave da CA")
    _write(root / "manager" / "backups" / "manager-v0002.db", "cópia do migrate")
    _write(root / "manager" / "logs" / "provision.log", "log")
    _write(root / "manager" / "local-accounts" / "a.json", "{}")
    return cfg


@pytest.fixture
def state(tmp_path: Path):
    cfg_path = make_state(tmp_path)
    return load_manager_config(cfg_path), FakePlatform(tmp_path)


def sid(cfg) -> str:
    db = Database(cfg.database)
    try:
        return server_id(db)
    finally:
        db.close()


def run_backup(cfg, platform, **kw) -> bk.BackupReport:
    kw.setdefault("now", lambda: MOMENT)
    kw.setdefault("audit", lambda _cfg, _f: None)
    return bk.backup(cfg, platform=platform, **kw)


def members(archive: Path) -> list[str]:
    with tarfile.open(archive) as tar:
        return tar.getnames()


def manifest_of(archive: Path) -> dict:
    with tarfile.open(archive) as tar:
        return json.loads(tar.extractfile(bk.MANIFEST).read())


# ------------------------------------------------------------------------------ backup


def test_backup_contents_exclusions_and_manifest(state):
    cfg, platform = state
    rep = run_backup(cfg, platform)
    assert rep.path.parent == cfg.root / "backups"
    assert rep.path.name == f"tsm-backup-20261129T040000Z-" \
                            f"{sid(cfg).replace('-', '')[:8]}.tar"
    names = members(rep.path)
    assert names[-1] == bk.MANIFEST and names[-2] == bk.CONFIG_MEMBER
    for expected in ("projects", "projects/demo/history/repo.git/HEAD",
                     "projects/demo/history/journal", "projects/demo/shared/data/a.lua",
                     "projects/demo/workspaces", "etc/manager.json", "ssh/ssh_host_ed25519_key",
                     "tls/server.key", "tls/ca.crt", "manager/manager.db",
                     "manager/local-accounts/a.json"):
        assert expected in names, expected
    for excluded in ("projects/demo/history/staging", "projects/demo/history/tmp",
                     "projects/demo/history/lock", WS, "tls/ca", "tls/ca/ca.key",
                     "manager/backups", "manager/logs", "manager/manager.db-wal",
                     "projects/vazio"):
        assert not any(n == excluded or n.startswith(excluded + "/") for n in names), excluded
    m = manifest_of(rep.path)
    assert m["format"] == 1 and m["schema"] == 3 and m["with_workspaces"] is False
    assert m["server_id"] == sid(cfg)
    assert m["config"]["in_root"] == "etc/manager.json"
    assert [e["path"] for e in m["entries"]] == names[:-2]
    entry = {e["path"]: e for e in m["entries"]}["projects/demo/shared/data/a.lua"]
    assert entry["sha256"] == hashlib.sha256(b"a = 1\n").hexdigest() and entry["size"] == 6
    assert entry["uid"] == 6 % 7 + 19000  # do dono (falso) do arquivo
    side = rep.path.with_name(rep.path.name + ".sha256").read_text("ascii")
    assert side == f"{rep.sha256}  {rep.path.name}\n"
    assert hashlib.sha256(rep.path.read_bytes()).hexdigest() == rep.sha256
    assert rep.entries == len(m["entries"]) and rep.size == rep.path.stat().st_size
    assert sorted(p.name for p in rep.path.parent.iterdir()) == sorted(
        [".lock", rep.path.name, rep.path.name + ".sha256"])


def test_database_copy_is_consistent_and_carries_the_live_owner(state):
    cfg, platform = state
    db = Database(cfg.database)
    with db.transaction() as conn:
        conn.execute("INSERT INTO audit_logs (at, event, fields) VALUES ('x', 'antes', '{}')")
    db.close()
    rep = run_backup(cfg, platform)
    with tarfile.open(rep.path) as tar:
        data = tar.extractfile("manager/manager.db").read()
    copy = Path(cfg.root.parent / "copia.db")
    copy.write_bytes(data)
    conn = sqlite3.connect(copy)
    assert conn.execute("SELECT event FROM audit_logs").fetchall() == [("antes",)]
    conn.close()
    live = os.lstat(cfg.database)
    e = {e["path"]: e for e in manifest_of(rep.path)["entries"]}["manager/manager.db"]
    assert (e["uid"], e["mode"]) == (platform.owner(live)[0], live.st_mode & 0o7777)
    assert e["size"] == len(data)


def test_with_workspaces_includes_the_device_trees(state):
    cfg, platform = state
    names = members(run_backup(cfg, platform, with_workspaces=True).path)
    assert f"{WS}/tree/data/a.lua" in names
    assert manifest_of(run_backup(cfg, platform, with_workspaces=True,
                                  now=lambda: MOMENT.replace(second=1)).path)[
        "with_workspaces"] is True


def test_config_outside_root_goes_only_as_the_config_member(tmp_path):
    cfg = load_manager_config(make_state(tmp_path, config_in_root=False))
    rep = run_backup(cfg, FakePlatform(tmp_path))
    m = manifest_of(rep.path)
    assert m["config"]["in_root"] is None
    with tarfile.open(rep.path) as tar:
        assert tar.extractfile(bk.CONFIG_MEMBER).read() == cfg.path.read_bytes()


def test_backup_refusals_leave_no_final_file(state, monkeypatch):
    cfg, platform = state
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, FakePlatform(cfg.root.parent, is_root=False))
    assert e.value.code == bk.EXIT_USAGE and "root" in str(e.value)
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, platform, keep=0)
    assert e.value.code == bk.EXIT_USAGE

    class Usage:
        free = 10

    monkeypatch.setattr(bk.shutil, "disk_usage", lambda _p: Usage())
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, platform)
    assert e.value.code == bk.EXIT_REFUSED and "espaço insuficiente" in str(e.value)
    assert [p.name for p in (cfg.root / "backups").iterdir()] == [".lock"]


def test_missing_database_and_missing_server_id(tmp_path):
    cfg = load_manager_config(make_state(tmp_path))
    conn = sqlite3.connect(cfg.database)
    conn.execute("DELETE FROM meta WHERE key = 'server_id'")
    conn.commit()
    conn.close()
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, FakePlatform(tmp_path))
    assert e.value.code == bk.EXIT_REFUSED and "server_id" in str(e.value)
    assert not any(n.endswith(".tar") for n in os.listdir(cfg.root / "backups"))
    for suffix in ("", "-wal", "-shm"):
        Path(f"{cfg.database}{suffix}").unlink(missing_ok=True)
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, FakePlatform(tmp_path))
    assert "banco ausente" in str(e.value)


def test_symlink_in_the_state_is_refused(state):
    cfg, platform = state
    try:
        os.symlink(cfg.root / "ssh", cfg.root / "projects" / "demo" / "shared" / "link")
    except OSError as exc:
        pytest.skip(f"sem privilégio para symlink: {exc}")
    with pytest.raises(bk.BackupError) as e:
        run_backup(cfg, platform)
    assert e.value.code == bk.EXIT_REFUSED and "não suportada" in str(e.value)


def test_busy_project_lock_refuses(state):
    cfg, platform = state
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with file_lock(cfg.root / "projects" / "demo" / "history" / "lock", timeout=5):
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    try:
        with pytest.raises(bk.BackupError) as e:
            run_backup(cfg, platform, lock_timeout=0.2)
        assert e.value.code == bk.EXIT_REFUSED and "projeto ocupado: demo" in str(e.value)
    finally:
        release.set()
        t.join()


def test_publication_waits_for_the_backup_lock(state, monkeypatch):
    cfg, platform = state
    inside = threading.Event()
    real = bk._snapshot

    def slow_snapshot(db_path, target):
        inside.set()
        time.sleep(0.5)
        return real(db_path, target)

    monkeypatch.setattr(bk, "_snapshot", slow_snapshot)
    waited: list[float] = []

    def publisher() -> None:
        inside.wait(5)
        start = time.monotonic()
        with file_lock(cfg.root / "projects" / "demo" / "history" / "lock", timeout=10):
            waited.append(time.monotonic() - start)

    t = threading.Thread(target=publisher)
    t.start()
    rep = run_backup(cfg, platform)
    t.join()
    assert waited and waited[0] >= 0.4 and rep.lock_s >= 0.5


def test_retention_removes_only_the_oldest_of_the_pattern(state):
    cfg, platform = state
    d = cfg.root / "backups"
    d.mkdir()
    olds = [f"tsm-backup-2026112{i}T040000Z-0123abcd.tar" for i in range(1, 4)]
    for name in olds:
        _write(d / name, "x")
        _write(d / f"{name}.sha256", "x")
    _write(d / "outra-coisa.tar", "não é do padrão")
    rep = run_backup(cfg, platform, keep=2)
    assert rep.removed == olds[:2]
    left = sorted(p.name for p in d.iterdir())
    assert left == sorted([".lock", "outra-coisa.tar", olds[2], f"{olds[2]}.sha256",
                           rep.path.name, f"{rep.path.name}.sha256"])


def test_leftovers_of_an_interrupted_backup_are_removed(state):
    cfg, platform = state
    d = cfg.root / "backups"
    _write(d / ".abc.partial", "meio arquivo")
    (d / ".work-abc").mkdir()
    run_backup(cfg, platform)
    assert not any(p.name.endswith(".partial") or p.name.startswith(".work-")
                   for p in d.iterdir())


def test_audit_event_in_the_live_database(state):
    cfg, platform = state
    rep = bk.backup(cfg, platform=platform, now=lambda: MOMENT)
    conn = sqlite3.connect(cfg.database)
    rows = conn.execute("SELECT fields FROM audit_logs WHERE event = 'backup_created'"
                        ).fetchall()
    conn.close()
    assert [json.loads(r[0]) for r in rows] == [{"name": rep.path.name, "sha256": rep.sha256,
                                                 "size": rep.size, "with_workspaces": False}]


# ----------------------------------------------------------------------------- restore


def _move_away(cfg) -> Path:
    old = cfg.root.with_name("srv-antigo")
    os.rename(cfg.root, old)
    return old


def _tree(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        out[rel] = p.read_bytes() if p.is_file() else None
    return out


def _restorable(cfg, archive: Path) -> Path:
    """Copia o arquivo para fora de ``<root>`` (o ``<root>`` vai sumir) com o ``.sha256``."""
    dest = cfg.root.parent / "bk" / archive.name
    dest.parent.mkdir(exist_ok=True)
    dest.write_bytes(archive.read_bytes())
    dest.with_name(dest.name + ".sha256").write_bytes(
        archive.with_name(archive.name + ".sha256").read_bytes())
    return dest


def test_restore_round_trip_into_an_empty_root(state):
    cfg, platform = state
    archive = _restorable(cfg, run_backup(cfg, platform).path)
    old = _move_away(cfg)
    restorer = FakePlatform(cfg.root.parent)
    rep = bk.restore(archive, cfg.path, platform=restorer)
    assert rep.restored and rep.root == cfg.root and rep.manifest.schema == 3
    before, after = _tree(old), _tree(cfg.root)
    dropped = ("backups", "tls/ca", "manager/backups", "manager/logs",
               "projects/demo/history/staging", "projects/demo/history/tmp",
               "projects/demo/history/lock", f"{WS}", "manager/manager.db")
    expected = {k: v for k, v in before.items()
                if not any(k == d or k.startswith(d + "/") for d in dropped)
                and not k.startswith("manager/manager.db")}
    expected[f"{WS.rsplit('/', 1)[0]}"] = None
    assert {k: v for k, v in after.items() if k != "manager/manager.db"} == expected
    assert sid(cfg) == rep.manifest.server_id
    m = rep.manifest
    assert restorer.applied["projects/demo/shared/data/a.lua"] == next(
        (e.uid, e.gid, e.mode) for e in m.entries if e.path == "projects/demo/shared/data/a.lua")
    assert "etc/manager.json" in restorer.applied
    assert not any(p.name.startswith(bk.RESTORE_PREFIX) for p in cfg.root.iterdir())


def test_restore_with_workspaces_and_config_outside_root(tmp_path):
    cfg = load_manager_config(make_state(tmp_path, config_in_root=False))
    archive = _restorable(cfg, run_backup(cfg, FakePlatform(tmp_path),
                                          with_workspaces=True).path)
    _move_away(cfg)
    cfg.path.unlink()
    restorer = FakePlatform(tmp_path)
    bk.restore(archive, cfg.path, platform=restorer)
    assert (cfg.root / WS / "tree" / "data" / "a.lua").read_bytes() == b"a = 2\n"
    assert load_manager_config(cfg.path).root == cfg.root
    assert "config" in restorer.applied


def test_check_only_writes_nothing_and_needs_no_root(state):
    cfg, platform = state
    archive = _restorable(cfg, run_backup(cfg, platform).path)
    _move_away(cfg)
    rep = bk.restore(archive, cfg.path, check_only=True,
                     platform=FakePlatform(cfg.root.parent, is_root=False))
    assert not rep.restored and not cfg.root.exists()


def _rewrite(archive: Path, change) -> Path:
    """Arquivo novo a partir de ``archive``: ``change(name, data)`` → lista de membros."""
    out = archive.with_name("mexido.tar")
    with tarfile.open(archive) as src, tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as dst:
        for m in src:
            data = src.extractfile(m).read() if m.isreg() else None
            for info, payload in change(m, data):
                dst.addfile(info, io.BytesIO(payload) if payload is not None else None)
    out.with_name(out.name + ".sha256").write_text(
        f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n", "ascii")
    return out


def _same(m, data):
    return [(m, data)]


def _flip(target):
    def change(m, data):
        if m.name == target:
            return [(m, bytes([data[0] ^ 1]) + data[1:])]
        return [(m, data)]
    return change


def _extra(name, kind=tarfile.REGTYPE, linkname=""):
    def change(m, data):
        if m.name == bk.CONFIG_MEMBER:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, linkname
            info.size = 1 if kind == tarfile.REGTYPE else 0
            return [(info, b"x" if kind == tarfile.REGTYPE else None), (m, data)]
        return [(m, data)]
    return change


def _drop(target):
    return lambda m, data: [] if m.name == target else [(m, data)]


def _manifest_edit(edit):
    def change(m, data):
        if m.name == bk.MANIFEST:
            d = json.loads(data)
            edit(d)
            raw = json.dumps(d).encode()
            m.size = len(raw)
            return [(m, raw)]
        return [(m, data)]
    return change


def _schema_99(d):
    d["schema"] = 99


def _ca_entry(d):
    d["entries"].append({"path": "tls/ca", "type": "dir", "mode": 0o700, "uid": 0, "gid": 0,
                         "mtime_ns": 0})


@pytest.mark.parametrize(("change", "message"), [
    (_flip("projects/demo/shared/data/a.lua"), "não confere com o manifesto"),
    (_extra("projects/demo/shared/novo"), "não conferem com o manifesto"),
    (_drop("ssh/ssh_host_ed25519_key"), "não conferem com o manifesto"),
    (_extra("../fora"), "caminho recusado"),
    (_extra("projects/demo/shared/link", tarfile.SYMTYPE, "/etc/passwd"), "não suportado"),
    (_drop(bk.MANIFEST), "manifesto ausente"),
    (_manifest_edit(_schema_99), "mais novo"),
    (_manifest_edit(_ca_entry), "não conferem com o manifesto"),
], ids=["byte trocado", "membro extra", "membro faltando", "..", "symlink",
        "sem manifesto", "esquema mais novo", "chave da CA"])
def test_restore_refusals_leave_the_target_untouched(state, change, message):
    cfg, platform = state
    archive = _rewrite(_restorable(cfg, run_backup(cfg, platform).path), change)
    _move_away(cfg)
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=FakePlatform(cfg.root.parent))
    assert e.value.code == bk.EXIT_REFUSED and message in str(e.value)
    assert not cfg.root.exists()


def test_restore_target_refusals(state):
    cfg, platform = state
    archive = _restorable(cfg, run_backup(cfg, platform).path)
    p = FakePlatform(cfg.root.parent)
    # destino não vazio (o próprio estado de origem)
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path.with_name("outra.json"), platform=p)
    assert "no backup, a config estava em etc/manager.json" in str(e.value)
    _move_away(cfg)
    _write(cfg.root / "algo", "x")
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=p)
    assert "não está vazio" in str(e.value) and _tree(cfg.root) == {"algo": b"x"}
    (cfg.root / "algo").unlink()
    # .sha256 ausente e diferente
    side = archive.with_name(archive.name + ".sha256")
    good = side.read_bytes()
    side.unlink()
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=p)
    assert ".sha256 ausente" in str(e.value)
    side.write_text("0" * 64 + "  x\n", "ascii")
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=p)
    assert "não confere com o .sha256" in str(e.value)
    side.write_bytes(good)
    # truncado (com o .sha256 do truncado)
    cut = archive.with_name("cortado.tar")
    cut.write_bytes(archive.read_bytes()[:4096])
    cut.with_name(cut.name + ".sha256").write_text(
        hashlib.sha256(cut.read_bytes()).hexdigest() + "  cortado.tar\n", "ascii")
    with pytest.raises(bk.BackupError) as e:
        bk.restore(cut, cfg.path, platform=p)
    assert e.value.code == bk.EXIT_REFUSED
    assert list(cfg.root.iterdir()) == []
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=FakePlatform(cfg.root.parent, is_root=False))
    assert e.value.code == bk.EXIT_USAGE


def test_io_failure_during_extraction_leaves_no_staging(state, monkeypatch):
    cfg, platform = state
    archive = _restorable(cfg, run_backup(cfg, platform).path)
    _move_away(cfg)
    calls = []
    real = bk._write_checked

    def failing(target, f, e):
        calls.append(e.path)
        if len(calls) == 3:
            raise OSError("disco cheio (simulado)")
        return real(target, f, e)

    monkeypatch.setattr(bk, "_write_checked", failing)
    with pytest.raises(bk.BackupError) as e:
        bk.restore(archive, cfg.path, platform=FakePlatform(cfg.root.parent))
    assert e.value.code == bk.EXIT_FAIL and "disco cheio" in str(e.value)
    assert list(cfg.root.iterdir()) == [] and not cfg.path.exists()


@pytest.mark.parametrize("name", ["", "/abs", "a/../b", "a//b", "./a", "a\\b", "a\0b"])
def test_safe_rel_refuses(name):
    with pytest.raises(bk.BackupError):
        bk.safe_rel(name, posix=True)


def test_safe_rel_colon_only_on_windows():
    assert bk.safe_rel("a:b", posix=True) == "a:b"
    with pytest.raises(bk.BackupError):
        bk.safe_rel("a:b", posix=False)


# --------------------------------------------------------------------------------- CLI


def cli(*argv: str) -> tuple[int, str, str]:
    from tsm_manager.cli import run

    out, err = io.StringIO(), io.StringIO()
    return run(list(argv), out, err), out.getvalue(), err.getvalue()


def test_cli_backup_check_and_restore(tmp_path, monkeypatch):
    cfg_path = make_state(tmp_path, config_in_root=False)
    monkeypatch.setattr(bk, "_audit", lambda _cfg, _f: None)
    code, out, err = cli("backup", "--config", str(cfg_path), "--keep", "3")
    assert code == 0, err
    archive = Path(out.splitlines()[0].removeprefix("backup: "))
    assert "workspaces: não" in out and "sha256: " in out and "travados" in out
    cfg = load_manager_config(cfg_path)
    dest = _restorable(cfg, archive)
    _move_away(cfg)
    cfg_path.unlink()
    code, out, err = cli("restore", str(dest), "--config", str(cfg_path), "--check")
    assert code == 0, err
    assert "arquivo conferido" in out and "nada gravado" in out and not cfg.root.exists()
    code, out, err = cli("restore", str(dest), "--config", str(cfg_path))
    assert code == 0, err
    assert "esquema: versão 3 de 3\n" in out and "tls renew" in out
    assert load_manager_config(cfg_path).root == cfg.root
    code, out, err = cli("restore", str(dest), "--config", str(cfg_path))
    assert code == 3 and "não está vazio" in err
    os.rename(cfg.root, cfg.root.with_name("srv-restaurado"))
    code, out, err = cli("restore", str(dest), "--config", str(cfg_path))
    assert code == 3 and "--config já existe" in err and not cfg.root.exists()


def test_cli_backup_refusal_and_io_failure(tmp_path, monkeypatch):
    cfg_path = make_state(tmp_path)
    cfg = load_manager_config(cfg_path)
    for suffix in ("", "-wal", "-shm"):
        Path(f"{cfg.database}{suffix}").unlink(missing_ok=True)
    code, _, err = cli("backup", "--config", str(cfg_path))
    assert code == 3 and "banco ausente" in err

    def broken(*_a, **_k):
        raise OSError("sem acesso (simulado)")

    monkeypatch.setattr(bk, "backup", broken)
    monkeypatch.setattr(bk, "restore", broken)
    code, _, err = cli("backup", "--config", str(cfg_path))
    assert code == 1 and "sem acesso" in err
    code, _, err = cli("restore", "x.tar", "--config", str(tmp_path / "c.json"))
    assert code == 1 and "sem acesso" in err
    monkeypatch.undo()
    code, _, err = cli("restore", str(tmp_path / "nada.tar"), "--config",
                       str(tmp_path / "c.json"))
    assert code == 3 and "não encontrado" in err


def test_schema_pending_after_restore_is_reported(state, monkeypatch):
    cfg, platform = state
    archive = _restorable(cfg, run_backup(cfg, platform).path)
    _move_away(cfg)
    monkeypatch.setattr(bk, "_latest_schema", lambda: 4)
    monkeypatch.setattr(bk, "Platform", lambda: FakePlatform(cfg.root.parent))
    code, out, err = cli("restore", str(archive), "--config", str(cfg.path))
    assert code == 0, err
    assert "versão 3 de 4 (1 migration(s) pendente(s)" in out
