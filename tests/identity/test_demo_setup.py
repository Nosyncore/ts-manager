"""``scripts/collab_local_setup.py`` num diretório temporário e numa porta livre.

Os dois modos do script: só o Manager (banco migrado, projeto em r1, nenhum dispositivo) e
o automático (admin e dois PCs cadastrados e aprovados pelo Manager real). O ``--reset``
só apaga um diretório criado pelo próprio script.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tests.manager.server import free_port
from tsm_common.protocol import REVISION_FILE
from tsm_manager.db import Database

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "collab_local_setup.py"
MIGRATIONS = sorted(p.stem for p in (REPO_ROOT / "server" / "src" / "tsm_manager" / "db"
                                     / "migrations").glob("*.sql"))


def setup(root: Path, *args: str, port: int | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), "--root", str(root), "--port",
                           str(port or free_port()), *args], capture_output=True, text=True,
                          encoding="utf-8", timeout=180,
                          env=os.environ | {"PYTHONIOENCODING": "utf-8"})


def rows(root: Path, sql: str) -> list[dict]:
    db = Database(root / "srv" / "manager" / "manager.db")
    try:
        with db.read() as conn:
            return [dict(r) for r in conn.execute(sql).fetchall()]
    finally:
        db.close()


def shared_revision(root: Path) -> int:
    info = json.loads((root / "srv" / "projects" / "demo" / "shared" / REVISION_FILE)
                      .read_text(encoding="utf-8"))
    return info["revision"]


def test_manager_only(tmp_path):
    root = tmp_path / "demo-env"
    port = free_port()
    r = setup(root, "--manager-only", port=port)
    assert r.returncode == 0, r.stderr
    applied = [row["name"] for row in rows(root, "SELECT * FROM schema_migrations "
                                                 "ORDER BY version")]
    assert len(applied) == len(MIGRATIONS)
    assert shared_revision(root) == 1
    assert rows(root, "SELECT id FROM devices") == []
    assert rows(root, "SELECT id FROM users") == []
    assert not (root / "setup-serve.log").exists()  # o Manager não subiu
    assert not any((root / pc).exists() for pc in ("admin", "pcA", "pcB"))
    # a sequência impressa cobre a demo inteira, com a porta escolhida
    for command in ("bootstrap-admin", "requests approve", "admin invite create",
                    "admin devices revoke", "verify", "teardown --stop-daemon"):
        assert command in r.stdout
    assert f"--port {port}" in r.stdout and f"http://127.0.0.1:{port}" in r.stdout

    again = setup(root, "--manager-only")
    assert again.returncode == 2 and "--reset" in again.stderr
    (root / "srv" / "intruso.txt").write_text("x", encoding="utf-8")
    again = setup(root, "--manager-only", "--reset")
    assert again.returncode == 0, again.stderr
    assert not (root / "srv" / "intruso.txt").exists() and shared_revision(root) == 1


def test_automatic_mode_enrolls_three_active_devices(tmp_path):
    root = tmp_path / "demo-env"
    r = setup(root)
    assert r.returncode == 0, r.stderr
    devices = rows(root, "SELECT d.status, u.role FROM devices d JOIN users u "
                         "ON u.id = d.user_id")
    assert sorted((d["status"], d["role"]) for d in devices) == [
        ("active", "admin"), ("active", "developer"), ("active", "developer")]
    assert shared_revision(root) == 1
    for pc in ("admin", "pcA", "pcB"):
        assert (root / pc / "home" / "config.json").is_file()
        assert f"{pc}: dispositivo" in r.stdout


def test_reset_refuses_directory_without_marker(tmp_path):
    root = tmp_path / "alheio"
    root.mkdir()
    (root / "dados.txt").write_text("não apagar", encoding="utf-8")
    r = setup(root, "--reset")
    assert r.returncode == 2 and "nada apagado" in r.stderr
    r = setup(root, "--reset", "--manager-only")
    assert r.returncode == 2 and "nada apagado" in r.stderr
    assert (root / "dados.txt").read_text(encoding="utf-8") == "não apagar"
