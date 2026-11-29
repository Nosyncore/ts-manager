"""Backup de um contêiner de produção e restauração num volume novo (``linux/arm64``).

O contêiner A (imagem de produção, API por TLS, portas publicadas em ``127.0.0.1``) recebe
admin e Ana com o Mutagen ligado e uma publicação; o ``tsm-manager backup`` roda dentro dele
como root (``docker exec -u root``, como o timer do host) e o arquivo é copiado para o
Windows. A é removido; o ``tsm-manager restore`` roda como root num contêiner de uma vez
sobre um volume vazio (B), com o arquivo montado só leitura, como no procedimento. O
contêiner B sobe nas mesmas portas: o entrypoint roda ``migrate`` e ``reconcile``.

- arquivo ``root:root 0600`` em ``/srv/ts/backups`` (``0700``); donos, modos e conteúdo de B
  iguais aos de A, fora o que o backup deixa de fora;
- mesmo ``server_id``, chave de host e certificado; ``verify`` ok;
- os Clients seguem sem mudança: o Mutagen reconecta, o upload recomeça a partir da pasta
  local (o workspace volta vazio) na primeira publicação, e o ``pull`` traz a revisão nova;
- com ``--with-workspaces``, os donos numéricos dos workspaces voltam iguais;
- restauração num volume não vazio recusada; capacidades iguais às da lista mínima.
"""

from __future__ import annotations

import json
import os
import ssl
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.integration.conftest import DEMO, wait_until
from tests.integration_ssh.conftest import (
    CONTAINER_CAPABILITIES,
    PLATFORM,
    SERVER_CONFIG,
    TLS_API_PORT,
    VENV,
    MgrContainer,
    docker,
    host_keys_of,
    wait_server,
    write_server_config,
)
from tests.integration_ssh.device_box import BoxManager, approve, bind
from tests.integration_ssh.test_tls_ssh import TlsPc, TlsServer

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

SPELLS = "data/scripts/spells.lua"
BACKUPS = "/srv/ts/backups"
world: dict = {}

# o que o backup deixa de fora (ou que muda por natureza) não entra na comparação
LISTING = (
    "cd /srv/ts && find . -mindepth 1 "
    "\\( -path ./backups -o -path ./tls/ca -o -path ./manager/backups -o -path ./manager/logs "
    "-o -path './manager/manager.db*' -o -path './projects/*/workspaces/*' "
    "-o -path './projects/*/history/staging' -o -path './projects/*/history/tmp' "
    "-o -path './projects/*/history/lock' \\) -prune -o "
    "\\( -type f -printf '%P f %U:%G %m ' -exec sh -c 'sha256sum < \"$1\" | cut -c1-16' _ {} \\; "
    "\\) -o -printf '%P %y %U:%G %m\\n' | sort")
WORKSPACES = ("cd /srv/ts && find projects/demo/workspaces -mindepth 1 -printf '%P %y %U:%G %m\\n'"
              " | sort")


class RestoreServer(TlsServer):
    """``TlsServer`` que troca de volume (A → B) mantendo as portas."""

    def __init__(self, image: str) -> None:
        super().__init__(image, f"tsm-server-rst-a-{os.urandom(4).hex()}")
        self.volumes = [self.volume]

    def use(self, volume: str) -> None:
        self.volume = volume
        self.volumes.append(volume)

    def on(self, volume: str, script: str) -> str:
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint", "/bin/sh", "-v",
                      f"{volume}:/srv/ts", self.image, "-c", script, timeout=600).stdout

    def restore(self, volume: str, archive: Path, *extra: str):
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint",
                      f"{VENV}/tsm-manager", "-v", f"{volume}:/srv/ts", "-v",
                      f"{archive.parent}:/restore:ro", self.image, "restore",
                      f"/restore/{archive.name}", "--config", SERVER_CONFIG, *extra,
                      timeout=600, check=False)

    def cleanup(self) -> None:
        for name in self.names:
            docker("rm", "-f", name, check=False)
        for volume in self.volumes:
            docker("volume", "rm", "-f", volume, check=False)


def health(server: TlsServer) -> dict:
    ctx = ssl.create_default_context(cafile=str(world["ca"]))
    with urllib.request.urlopen(f"{server.url}/health", context=ctx, timeout=60) as r:
        return json.loads(r.read())


def backup_in(server: TlsServer, *extra: str) -> tuple[str, str]:
    out = docker("exec", "-u", "root", server.name, f"{VENV}/tsm-manager", "backup", "--config",
                 SERVER_CONFIG, *extra, timeout=600).stdout
    name = out.splitlines()[0].removeprefix(f"backup: {BACKUPS}/")
    return name, out


def copy_out(server: TlsServer, name: str, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    for n in (name, f"{name}.sha256"):
        docker("cp", f"{server.name}:{BACKUPS}/{n}", str(dest / n))
    return dest / name


@pytest.fixture(scope="module")
def server(server_image) -> Iterator[RestoreServer]:
    s = RestoreServer(server_image)
    try:
        write_server_config(server_image, s.volume, s.config())
        yield s
    finally:
        s.cleanup()


@pytest.fixture(scope="module")
def pcs(server, tmp_path_factory, mutagen_exe, ssh_dir) -> Iterator[dict[str, TlsPc]]:
    server.run()
    wait_server(server.name)
    ca = tmp_path_factory.mktemp("rst-ca") / "ca.crt"
    ca.write_text(server.on(server.volume, "cat /srv/ts/tls/ca.crt"), encoding="ascii")
    world["ca"] = ca
    box = BoxManager(MgrContainer(server.name, server.volume, server.ports[22],
                                  host_keys_of(server.name)))
    docker("cp", f"{DEMO}{os.sep}.", f"{server.name}:/opt/demo")
    box.cli("init-project", "--project", "demo", "--from", "/opt/demo")
    world["box"] = box
    base = tmp_path_factory.mktemp("rst-pcs")
    pcs = {name: TlsPc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir,
                       server=server) for name, n in (("admin", 1), ("ana", 2))}
    try:
        yield pcs
    finally:
        for pc in pcs.values():
            pc.teardown()


def test_backup_of_a_running_server(server, pcs, tmp_path_factory):
    admin, ana, box = pcs["admin"], pcs["ana"], world["box"]
    ca = world["ca"]
    boot = json.loads(box.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = admin.json("enroll", "--manager", admin.url, "--invite", boot["code"], "--name",
                     "Admin", "--ca-file", str(ca))
    box.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    inv = admin.json("admin", "invite", "create", "--project", "demo")
    approve(admin, ana.json("enroll", "--manager", ana.url, "--invite", inv["code"], "--name",
                            "Ana", "--ca-file", str(ca)))
    for pc in (admin, ana):
        bind(pc)
    wait_until(lambda: admin.connected() and ana.connected(), 180, 1, "sessões conectadas")
    ana.edit(SPELLS, b"mana = 20", b"mana = 21")
    assert "publicado: r2" in ana.tsm("publish", SPELLS, "-m", "mana")[1]
    admin.tsm("pull", "--wait", "300")

    start = time.monotonic()
    name, out = backup_in(server)
    world["backup_s"] = round(time.monotonic() - start, 1)
    world["backup_out"] = out
    stat = server.on(server.volume, f"stat -c '%n %U:%G %a' {BACKUPS} {BACKUPS}/{name} "
                                    f"{BACKUPS}/{name}.sha256")
    assert stat.splitlines() == [f"{BACKUPS} root:root 700", f"{BACKUPS}/{name} root:root 600",
                                 f"{BACKUPS}/{name}.sha256 root:root 600"]
    time.sleep(1.1)  # nomes com resolução de segundos
    ws_name, _ = backup_in(server, "--with-workspaces")
    dest = tmp_path_factory.mktemp("rst-copia")
    world["archive"] = copy_out(server, name, dest)
    world["archive_ws"] = copy_out(server, ws_name, dest)
    world["listing"] = server.on(server.volume, LISTING)
    world["workspaces"] = server.on(server.volume, WORKSPACES)
    world["health"] = health(server)
    world["host_keys"] = host_keys_of(server.name)
    world["cert"] = ssl.get_server_certificate(("127.0.0.1", server.ports[TLS_API_PORT]))
    assert "tsm-d-" in world["workspaces"]
    print(f"\nbackup no contêiner: {world['backup_s']} s\n{out}")


def test_restore_into_a_new_volume(server):
    assert "archive" in world, "o backup falhou"
    docker("rm", "-f", server.name)
    volume_b = f"tsm-server-rst-b-{os.urandom(4).hex()}"
    server.use(volume_b)
    start = time.monotonic()
    r = server.restore(volume_b, world["archive"])
    world["restore_s"] = round(time.monotonic() - start, 1)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "restaurado em /srv/ts" in r.stdout and "esquema: versão 3 de 3" in r.stdout
    assert server.on(volume_b, LISTING) == world["listing"]
    ws = server.on(volume_b, WORKSPACES)
    assert ws == "" or all(" d " in line for line in ws.splitlines())  # só o diretório
    again = server.restore(volume_b, world["archive"])
    assert again.returncode == 3 and "não está vazio" in again.stderr
    assert server.on(volume_b, LISTING) == world["listing"]

    start = time.monotonic()
    server.run()
    wait_server(server.name)
    world["up_s"] = round(time.monotonic() - start, 1)
    world["b_started"] = start
    logs = server.logs()
    assert "reconcile" in logs, logs
    assert health(server)["server_id"] == world["health"]["server_id"]
    assert host_keys_of(server.name) == world["host_keys"]
    assert ssl.get_server_certificate(("127.0.0.1", server.ports[TLS_API_PORT])) == \
        world["cert"]
    box = BoxManager(MgrContainer(server.name, server.volume, server.ports[22],
                                  world["host_keys"]))
    assert box.cli("verify").returncode == 0
    world["box"] = box
    print(f"\nrestore: {world['restore_s']} s; contêiner B de pé em {world['up_s']} s")


def test_clients_continue_without_change(server, pcs):
    assert "box" in world and "up_s" in world, "a restauração falhou"
    admin, ana = pcs["admin"], pcs["ana"]
    wait_until(lambda: admin.connected() and ana.connected(), 300, 1, "Mutagen reconectado")
    reconnect_s = round(time.monotonic() - world["b_started"], 1)
    assert admin.json("whoami")["device"]["status"] == "active"
    ana.edit(SPELLS, b"mana = 21", b"mana = 22")
    start = time.monotonic()
    _, out, err = ana.tsm("publish", SPELLS, "-m", "depois da restauração")
    publish_s = round(time.monotonic() - start, 1)
    assert "publicado: r3" in out
    assert "o workspace no servidor estava vazio" in err
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 22" in (admin.work / SPELLS).read_bytes()
    print(f"\nMutagen reconectado {reconnect_s} s depois da subida de B; publicação com o "
          f"upload recomeçando: {publish_s} s")


def test_with_workspaces_keeps_the_numeric_owners(server):
    assert "archive_ws" in world, "o backup falhou"
    volume_c = f"tsm-server-rst-c-{os.urandom(4).hex()}"
    server.volumes.append(volume_c)
    r = server.restore(volume_c, world["archive_ws"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "workspaces: sim" in r.stdout
    restored = server.on(volume_c, WORKSPACES)
    owners = {(line.split()[0], line.split()[2], line.split()[3])
              for line in restored.splitlines()}
    before = {(line.split()[0], line.split()[2], line.split()[3])
              for line in world["workspaces"].splitlines()}
    assert owners == before and any(o[1].startswith("2000") for o in owners)


def test_capabilities_are_the_minimal_list(server):
    text = docker("exec", server.name, "capsh", "--print").stdout
    current = next(line for line in text.splitlines() if line.startswith("Current:"))
    found = {c.strip().upper().removeprefix("CAP_")
             for c in current.split(":", 1)[1].strip().split("=", 1)[0].split(",")}
    assert found == {c.upper().removeprefix("CAP_") for c in CONTAINER_CAPABILITIES}, current
