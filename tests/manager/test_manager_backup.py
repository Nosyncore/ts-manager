"""Backup e restauração com Git real: publicações concorrentes e o arquivo consistente.

O ``tsm-manager backup`` roda como processo enquanto o teste publica em laço no mesmo
projeto (lock entre processos). A restauração vai para o mesmo caminho, com o ``<root>``
original movido para outro nome ("outra máquina"), e o projeto restaurado é conferido:
o ``main`` do Git e os resultados de publicação no banco concordam, e o shared é o ``main``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests.manager.conftest import (
    assert_shared_is_main,
    dev,
    make_project,
    open_service,
)
from tsm_common.fsutil import file_lock
from tsm_manager.db import Database

pytestmark = pytest.mark.integration
SPELLS = "data/scripts/spells.lua"


def write_config(tmp: Path, root: Path) -> Path:
    cfg = tmp / "manager.json"
    cfg.write_text(json.dumps({
        "version": 2, "root": str(root), "shared_group": "tsm-readers",
        "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
        "projects": [{"id": "demo"}]}), encoding="utf-8")
    return cfg


def manager(*args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    r = subprocess.run([sys.executable, "-m", "tsm_manager", *args], capture_output=True,
                       text=True, encoding="utf-8", timeout=300)
    assert r.returncode in ok, f"tsm-manager {args}: {r.returncode}\n{r.stdout}{r.stderr}"
    return r


def archive_of(r: subprocess.CompletedProcess) -> Path:
    return Path(r.stdout.splitlines()[0].removeprefix("backup: "))


def published_commits(root: Path) -> set[str]:
    db = Database(root / "manager" / "manager.db")
    try:
        with db.read() as conn:
            rows = conn.execute("SELECT result FROM publications WHERE project_id = 'demo'"
                                ).fetchall()
    finally:
        db.close()
    out = set()
    for row in rows:
        result = json.loads(row["result"])
        if result.get("status") == "published":
            out.add(result["merge_commit"])  # o commit de main; "commit" é o do vínculo
    return out


def first_parent_commits(svc) -> list[str]:
    out = svc.git.run("rev-list", "--first-parent", "refs/heads/main").stdout
    return out.decode("ascii").split()


def test_backup_during_publications_is_consistent(tmp_path):
    svc = make_project(tmp_path)
    root = svc.layout.root
    cfg = write_config(tmp_path, root)
    a = dev(svc, "a")
    stop = threading.Event()
    published: list[int] = []
    errors: list[BaseException] = []

    def publisher() -> None:
        try:
            n = 0
            while not stop.is_set():
                n += 1
                data = a.files[SPELLS] + f"\n-- publicação {n}\n".encode()
                a.write(SPELLS, data)
                out = a.publish([SPELLS])
                assert out.status == "published", out.payload
                published.append(out.payload["revision"])
        except BaseException as exc:  # noqa: BLE001 - levado para a thread principal
            errors.append(exc)

    t = threading.Thread(target=publisher)
    t.start()
    try:
        reports = []
        for _ in range(2):
            time.sleep(1.1)  # nomes com resolução de segundos
            reports.append(manager("backup", "--config", str(cfg)))
    finally:
        stop.set()
        t.join(60)
    assert not errors, errors
    assert len(published) >= 2, published
    lock_times = [float(r.stdout.split("travados: ")[1].split(" s")[0]) for r in reports]
    print(f"\npublicações durante os backups: {len(published)}; tempo com os locks: "
          f"{lock_times} s")

    archive = archive_of(reports[-1])
    svc.store.db.close()
    os.rename(root, root.with_name("srv-antigo"))
    old_archive = root.with_name("srv-antigo") / "backups" / archive.name
    restored_cfg = tmp_path / "restaurada.json"
    out = manager("restore", str(old_archive), "--config", str(restored_cfg)).stdout
    assert "restaurado em" in out
    svc2 = open_service(root, svc.project)
    try:
        assert svc2.verify() == []
        info = assert_shared_is_main(svc2)
        commits = first_parent_commits(svc2)
        assert len(commits) == info.revision
        # todo commit de main depois de r1 tem o resultado no banco, e vice-versa
        assert set(commits[:-1]) == published_commits(root)
    finally:
        svc2.store.db.close()


def test_publication_beyond_the_lock_timeout_is_busy(tmp_path, monkeypatch):
    svc = make_project(tmp_path)
    cfg = write_config(tmp_path, svc.layout.root)
    a = dev(svc, "a")
    a.write(SPELLS, a.files[SPELLS] + b"\n-- espera\n")
    short = open_service(svc.layout.root, svc.project, lock_timeout=0.3)
    held, release = threading.Event(), threading.Event()

    def backup_holding_the_lock() -> None:  # o backup segura o lock como o comando faria
        with file_lock(svc.layout.lock, timeout=5):
            held.set()
            release.wait(10)

    t = threading.Thread(target=backup_holding_the_lock)
    t.start()
    held.wait(5)
    try:
        a.svc = short
        out = a.publish([SPELLS])
        assert out.status == "busy" and out.http_status == 503
    finally:
        release.set()
        t.join()
    assert a.publish([SPELLS]).status == "published"  # repetida depois do lock
    assert manager("backup", "--config", str(cfg)).returncode == 0
    short.store.db.close()


def test_cli_refusals_with_the_real_state(tmp_path):
    svc = make_project(tmp_path)
    root = svc.layout.root
    cfg = write_config(tmp_path, root)
    archive = archive_of(manager("backup", "--config", str(cfg), "--with-workspaces",
                                 "--keep", "1"))
    m = manager("restore", str(archive), "--config", str(tmp_path / "outra.json"), "--check",
                ok=(3,))
    assert "não está vazio" in m.stderr
    copy = tmp_path / "copia" / archive.name
    copy.parent.mkdir()
    copy.write_bytes(archive.read_bytes())
    copy.with_name(copy.name + ".sha256").write_bytes(
        archive.with_name(archive.name + ".sha256").read_bytes())
    svc.store.db.close()
    os.rename(root, root.with_name("srv-antigo"))
    check = manager("restore", str(copy), "--config", str(tmp_path / "outra.json"), "--check")
    assert "workspaces: sim" in check.stdout and not root.exists()
    data = bytearray(copy.read_bytes())
    data[len(data) // 2] ^= 1
    copy.write_bytes(bytes(data))
    bad = manager("restore", str(copy), "--config", str(tmp_path / "outra.json"), ok=(3,))
    assert "não confere com o .sha256" in bad.stderr and not root.exists()
