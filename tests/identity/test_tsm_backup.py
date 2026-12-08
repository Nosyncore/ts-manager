"""O ``tsm`` depois de uma restauração do Manager (processo, ``LocalProvisioner``).

"Outra máquina" = o ``<root>`` original movido para outro nome e a config apagada; o backup
é restaurado no mesmo caminho e o ``reconcile`` recria o portão e o ``tree/`` vazio do
dispositivo, como o entrypoint faz na subida do contêiner.

- Backup mais recente: mesmo ``server_id`` e a mesma sessão em cache. O Mutagen para o upload
  em ``halted-on-root-emptied`` (o workspace ficou vazio); o ``tsm publish`` reinicia a sessão
  a partir da pasta local e publica, com um aviso.
- Sessão em cache emitida depois do backup: o Manager restaurado não a conhece, e o primeiro
  comando faz um login novo e segue.
- Backup anterior à última publicação: as revisões seguintes se perdem no servidor. A
  publicação recebe ``stale_base``, o ``pull`` explica e pede ``--accept-older``, que leva a
  base para a revisão do Manager sem mexer na pasta local; a mudança volta com ``publish``.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from tests.identity.conftest import Pc
from tests.manager.conftest import DEMO
from tests.manager.server import Server
from tsm_client.cli import EXIT_REFUSED
from tsm_client.home import Home

pytestmark = pytest.mark.integration
SPELLS = "data/scripts/spells.lua"


@pytest.fixture
def world(tmp_path):
    srv = Server(tmp_path / "a", projects=("demo",))
    srv.cli("migrate")
    srv.cli("init-project", "--project", "demo", "--from", str(DEMO))
    srv.start()
    pc = Pc(tmp_path / "pc", 1, srv)
    boot = json.loads(srv.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = pc.json("enroll", "--manager", pc.url, "--invite", boot["code"], "--name", "Admin")
    srv.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    pc.json("bind", "--project", "demo", "--local", str(pc.work))
    try:
        yield srv, pc
    finally:
        pc.tsm("teardown", "--stop-daemon", expect=None)
        srv.stop()


def edit(pc: Pc, line: str) -> None:
    p = pc.work / SPELLS
    p.write_bytes(p.read_bytes() + f"\n{line}\n".encode())


def take_backup(srv: Server) -> Path:
    """Backup com o Manager no ar, copiado para fora do ``<root>`` (como a cópia externa)."""
    out = srv.cli("backup").stdout
    archive = Path(out.splitlines()[0].removeprefix("backup: "))
    dest = srv.tmp / "copias" / archive.name
    dest.parent.mkdir(exist_ok=True)
    for name in (archive.name, archive.name + ".sha256"):
        shutil.copyfile(archive.with_name(name), dest.with_name(name))
    return dest


def restore_elsewhere(srv: Server, pc: Pc, archive: Path) -> str:
    """Manager parado, ``<root>`` movido e config apagada; restauração, ``reconcile`` e subida.
    Com o transporte ``local``, o Mutagen do PC aponta direto para o workspace no ``<root>`` e
    o Windows não renomeia um diretório aberto: as sessões ficam pausadas durante a troca."""
    srv.stop()
    pc.tsm("pause")
    os.rename(srv.root, srv.root.with_name(f"srv-{len(list(srv.tmp.glob('srv-*')))}"))
    srv.cfg.unlink()
    out = srv.cli("restore", str(archive)).stdout
    srv.cli("reconcile")
    srv.start()
    pc.tsm("resume")
    return out


def server_id(srv: Server) -> str:
    return srv.rows("SELECT value FROM meta WHERE key = 'server_id'")[0]["value"]


def test_latest_backup_restored_keeps_the_client(world):
    srv, pc = world
    edit(pc, "-- antes do backup")
    assert "publicado: r2" in pc.tsm("publish", "--all", "-m", "antes")[1]
    sid = server_id(srv)
    archive = take_backup(srv)
    out = restore_elsewhere(srv, pc, archive)
    assert "esquema: versão 3 de 3" in out
    assert server_id(srv) == sid
    assert pc.json("whoami")["device"]["status"] == "active"  # sessão em cache aceita
    _, status, _ = pc.tsm("status")
    assert "halted-on-root-emptied" in status and "workspace no servidor vazio" in status
    edit(pc, "-- depois da restauração")
    _, out, err = pc.tsm("publish", "--all", "-m", "depois")
    assert "publicado: r3" in out
    assert "tsm: aviso: o workspace no servidor estava vazio" in err
    _, status, _ = pc.tsm("status")
    assert "halted" not in status
    assert srv.cli("verify").returncode == 0
    assert len(srv.audit("publish")) == 2  # r2 (do backup) e r3


def test_session_unknown_after_restore_logs_in_again(world):
    srv, pc = world
    home = Home(pc.home)
    archive = take_backup(srv)
    pc.tsm("logout")
    assert pc.json("whoami")["device"]["status"] == "active"  # sessão que o backup não tem
    token = json.loads(home.session_file.read_text("utf-8"))["token"]
    restore_elsewhere(srv, pc, archive)
    assert pc.json("history")  # primeiro comando depois da restauração: código 0
    assert json.loads(home.session_file.read_text("utf-8"))["token"] != token
    assert not home.refused_file.exists()


def test_backup_older_than_the_last_publication(world):
    srv, pc = world
    archive = take_backup(srv)  # r1
    edit(pc, "-- publicado depois do backup")
    assert "publicado: r2" in pc.tsm("publish", "--all", "-m", "depois do backup")[1]
    restore_elsewhere(srv, pc, archive)
    edit(pc, "-- mais uma mudança")
    code, _, err = pc.tsm("publish", "--all", "-m", "base perdida", expect=None)
    assert code == EXIT_REFUSED and "stale_base" in err
    code, _, err = pc.tsm("pull", "--wait", "30", expect=None)
    assert code == EXIT_REFUSED
    assert "o Manager está em r1 e a base local em r2" in err and "--accept-older" in err
    _, out, _ = pc.tsm("pull", "--accept-older", "--wait", "60")
    assert "base levada para r1" in out and "1 mudança(s) local(is)" in out
    text = (pc.work / SPELLS).read_text("utf-8")
    assert "-- publicado depois do backup" in text and "-- mais uma mudança" in text
    assert "publicado: r2" in pc.tsm("publish", "--all", "-m", "republicado")[1]
    assert srv.cli("verify").returncode == 0
