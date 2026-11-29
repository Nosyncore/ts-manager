"""Contas SSH reconstruídas a partir do banco quando o contêiner é recriado (``linux/arm64``).

O contêiner roda a imagem de teste (produção + ``socat``) com o entrypoint completo
(``tini`` → ``tsm-entrypoint run``: preparo, ``migrate``, ``reconcile``, sshd e Manager) e
portas fixas no host, repetidas a cada recriação: o ``tsm`` dos PCs não muda nada entre uma
subida e outra. Cinco dispositivos cobrem os estados que a reconciliação reconstrói: admin e
Ana ativos (com o Mutagen ligado), Bia revogada, Caio com o usuário bloqueado e Duda
revogada e expurgada.

- recriar o contêiner no mesmo volume devolve as mesmas contas, com os mesmos UID e GID,
  donos e chaves, e o Mutagen reconecta sozinho (mesma chave de host);
- reiniciar com as contas existentes só confere;
- estado divergente no volume (dono trocado, UID fora da faixa da config) impede a subida,
  sem alterar o volume.
"""

from __future__ import annotations

import os
import socket
import time
from collections.abc import Iterator

import pytest

from tests.integration.conftest import DEMO, wait_until
from tests.integration_ssh.conftest import (
    API_PORT,
    PLATFORM,
    RELAY_PORT,
    MgrContainer,
    capability_args,
    check_image_files,
    container_running,
    docker,
    host_keys_of,
    pc_relay_port,
    pc_relay_source,
    server_config,
    wait_server,
    write_server_config,
)
from tests.integration_ssh.device_box import (
    KEYS_DIR,
    WORKSPACES,
    BoxManager,
    BoxPc,
    approve,
    bind,
    bootstrap_admin,
    enroll,
    reaches_gate,
)

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

SPELLS = "data/scripts/spells.lua"
PCS = {"admin": 1, "ana": 2, "bia": 3, "caio": 4, "duda": 5}
FIRST_UID = 20000
world: dict = {}


def free_ports(count: int) -> list[int]:
    socks = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


class Server:
    """Contêiner do servidor recriável no mesmo volume e nas mesmas portas do host."""

    def __init__(self, image: str, volume: str) -> None:
        self.image = image
        self.volume = volume
        inside = [22, RELAY_PORT, *(pc_relay_port(n) for n in PCS.values())]
        self.ports = dict(zip(inside, free_ports(len(inside)), strict=True))
        self.names: list[str] = []

    @property
    def name(self) -> str:
        return self.names[-1]

    def config(self, **provisioner) -> dict:
        data = server_config()
        data.pop("api")  # API por HTTP no loopback do contêiner, com os relays socat
        data["provisioner"].update(provisioner)
        data["ssh"].update({"host": "127.0.0.1", "port": self.ports[22]})
        return data

    def run(self) -> str:
        """Contêiner novo (sem esperar a subida); devolve o nome."""
        self.names.append(f"tsm-server-recreated-{os.urandom(4).hex()}")
        published = [a for inside, host in self.ports.items()
                     for a in ("-p", f"127.0.0.1:{host}:{inside}")]
        docker("run", "-d", "--platform", PLATFORM, "--name", self.name, "--hostname",
               "tsm-box", *capability_args(), *published, "-v", f"{self.volume}:/srv/ts",
               self.image, "/usr/local/sbin/tsm-entrypoint", "run")
        return self.name

    def up(self) -> MgrContainer:
        """Espera a subida completa e abre os relays de teste da API."""
        wait_server(self.name)
        check_image_files(self.name)
        docker("exec", "-d", self.name, "socat", f"TCP-LISTEN:{RELAY_PORT},fork,reuseaddr",
               f"TCP:127.0.0.1:{API_PORT}")
        for n in PCS.values():
            docker("exec", "-d", self.name, "socat",
                   f"TCP-LISTEN:{pc_relay_port(n)},fork,reuseaddr",
                   f"TCP:127.0.0.1:{API_PORT},bind={pc_relay_source(n)}")
        return MgrContainer(self.name, self.volume, self.ports[22], host_keys_of(self.name),
                            api_port=self.ports[RELAY_PORT],
                            pc_ports={n: self.ports[pc_relay_port(n)] for n in PCS.values()})

    def remove(self) -> None:
        docker("rm", "-f", self.name, check=False)

    def logs(self) -> str:
        r = docker("logs", self.name, check=False)
        return r.stdout + r.stderr

    def as_root(self, script: str) -> str:
        """Script como root num contêiner à parte com o volume (sem o entrypoint)."""
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint", "/bin/sh", "-v",
                      f"{self.volume}:/srv/ts", self.image, "-c", script, timeout=300).stdout

    def cleanup(self) -> None:
        for name in self.names:
            docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", self.volume, check=False)


@pytest.fixture(scope="module")
def server(manager_image) -> Iterator[Server]:
    s = Server(manager_image, f"tsm-server-recreated-srv-{os.urandom(4).hex()}")
    try:
        write_server_config(manager_image, s.volume, s.config())
        s.run()
        yield s
    finally:
        s.cleanup()


@pytest.fixture(scope="module")
def box(server) -> BoxManager:
    b = BoxManager(server.up())
    docker("cp", f"{DEMO}{os.sep}.", f"{server.name}:/opt/demo")
    b.cli("init-project", "--project", "demo", "--from", "/opt/demo")
    return b


@pytest.fixture(scope="module")
def pcs(box, tmp_path_factory, mutagen_exe, ssh_dir) -> Iterator[dict[str, BoxPc]]:
    base = tmp_path_factory.mktemp("recreated-pcs")
    pcs = {name: BoxPc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir)
           for name, n in PCS.items()}
    try:
        yield pcs
    finally:
        for pc in pcs.values():
            pc.teardown()


def accounts_state(box: BoxManager, accounts: list[str]) -> dict[str, str]:
    """Contas, grupos, expiração, chave e donos do workspace, por conta."""
    out = {}
    for account in accounts:
        gate = f"{WORKSPACES}/{account}"
        script = (f"getent passwd {account}; getent group {account}; "
                  f"getent shadow {account} | cut -d: -f1,2,8; id -nG {account} 2>/dev/null; "
                  f"sha256sum {KEYS_DIR}/{account} 2>/dev/null || echo sem chave; "
                  f"stat -c '%n %u:%g %a' {gate} {gate}/tree 2>/dev/null; "
                  f"find {gate} -printf '%u\\n' 2>/dev/null | sort -u | tr '\\n' ' '")
        out[account] = box.c.sh(script, check=False).stdout
    return out


def uid_of(box: BoxManager, pc: BoxPc) -> int:
    return box.device(pc.device_id)["ssh_uid"]


# ---------------------------------------------------------------- estado inicial


def test_devices_receive_fixed_uids_in_approval_order(box, pcs):
    admin = pcs["admin"]
    world["admin"] = bootstrap_admin(box, admin)
    for name in ("ana", "bia", "caio", "duda"):
        world[name] = enroll(admin, pcs[name], name.capitalize())
        approve(admin, world[name])
    uids = [uid_of(box, pcs[name]) for name in PCS]
    assert uids == list(range(FIRST_UID, FIRST_UID + len(PCS)))
    for name, uid in zip(PCS, uids, strict=True):
        account = pcs[name].account
        passwd = box.c.sh(f"getent passwd {account}").stdout.split(":")
        assert (int(passwd[2]), int(passwd[3])) == (uid, uid), name
    start = time.monotonic()
    for name in ("admin", "ana"):
        bind(pcs[name])
    wait_until(lambda: pcs["admin"].connected() and pcs["ana"].connected(), 180, 1,
               "sessões conectadas")
    world["bind_s"] = round(time.monotonic() - start, 1)
    pcs["ana"].edit(SPELLS, b"mana = 20", b"mana = 21")
    assert "publicado: r2" in pcs["ana"].tsm("publish", SPELLS, "-m", "mana")[1]
    pcs["admin"].tsm("pull", "--wait", "300")
    admin = pcs["admin"]
    admin.tsm("admin", "devices", "revoke", pcs["bia"].device_id)
    admin.tsm("admin", "users", "block", world["caio"]["user_id"])
    admin.tsm("admin", "devices", "revoke", pcs["duda"].device_id)
    box.cli("devices", "purge", pcs["duda"].device_id)
    assert "verify: ok" in box.cli("verify").stdout
    world["accounts"] = [pcs[name].account for name in PCS]
    world["before"] = accounts_state(box, world["accounts"])
    world["host_keys"] = box.c.host_keys
    print(f"\nUIDs: {dict(zip(PCS, uids, strict=True))}; bind de dois dispositivos "
          f"{world['bind_s']} s")


# ---------------------------------------------------------------- recriação


def test_recreated_container_restores_the_accounts(server, box, pcs):
    before = world["before"]
    assert "sem chave" in before[pcs["bia"].account]
    assert before[pcs["duda"].account].strip() == "sem chave"
    server.remove()
    start = time.monotonic()
    server.run()
    box.c = server.up()
    up_s = time.monotonic() - start
    logs = server.logs()
    for name, text in (("admin", "conta criada"), ("ana", "conta criada"),
                       ("bia", "conta desativada criada"), ("caio", "conta desativada criada"),
                       ("duda", "expurgo conferido")):
        line = next(x for x in logs.splitlines() if pcs[name].device_id in x
                    and x.startswith("reconcile:"))
        assert line.endswith(text), line
    assert "reconcile: ok (5 conferido(s), 0 ignorado(s))" in logs
    assert box.c.host_keys == world["host_keys"]
    assert accounts_state(box, world["accounts"]) == before
    assert "verify: ok" in box.cli("verify").stdout
    # o tsm dos PCs não mudou nada: o Mutagen reconecta sozinho, pelas mesmas portas
    wait_until(lambda: pcs["admin"].connected() and pcs["ana"].connected(), 300, 1,
               "Mutagen de volta depois da recriação")
    reconnect_s = time.monotonic() - start
    pcs["ana"].edit(SPELLS, b"mana = 21", b"mana = 22")
    assert "publicado: r3" in pcs["ana"].tsm("publish", SPELLS, "-m", "mana")[1]
    pcs["admin"].tsm("pull", "--wait", "300")
    assert b"mana = 22" in (pcs["admin"].work / SPELLS).read_bytes()
    assert reaches_gate(pcs["ana"].ssh("true"))
    for name in ("bia", "caio", "duda"):
        pc = pcs[name]
        assert pc.ssh_as(pc.account, "true").returncode == 255, name
    world["reconnect_s"] = round(reconnect_s, 1)
    print(f"\nsubida do contêiner recriado {up_s:.1f} s; Mutagen conectado "
          f"{reconnect_s:.1f} s depois de recriar")


def test_restart_reconciles_without_changes(server, box, pcs):
    before = accounts_state(box, world["accounts"])
    since = box.now()
    docker("restart", "-t", "30", server.name, timeout=300)
    box.c = server.up()
    r = docker("logs", "--since", since, server.name, check=False)
    lines = [x for x in (r.stdout + r.stderr).splitlines() if x.startswith("reconcile:")]
    assert len(lines) == 6, lines
    assert not any("criada" in x for x in lines), lines
    assert lines[-1] == "reconcile: ok (5 conferido(s), 0 ignorado(s))"
    assert accounts_state(box, world["accounts"]) == before
    wait_until(lambda: pcs["admin"].connected() and pcs["ana"].connected(), 300, 1,
               "Mutagen de volta depois do reinício")


# ---------------------------------------------------------------- estado divergente


def _volume_manifest(server: Server) -> str:
    """``/srv/ts`` sem o banco (a reconciliação registra a auditoria antes de recusar)."""
    return server.as_root("find /srv/ts -path /srv/ts/manager -prune -o "
                          "-printf '%p %U:%G %m %y %s\\n' | sort")


@pytest.mark.parametrize("case", ["workspace de outro dono", "faixa sem o UID"])
def test_divergent_state_stops_the_container(server, box, pcs, case):
    ana = pcs["ana"]
    gate = f"{WORKSPACES}/{ana.account}"
    uid = uid_of(box, ana)
    server.remove()
    if case == "workspace de outro dono":
        server.as_root(f"chown 12345 {gate}")
        expected = f"{gate} com outro dono (12345, esperado {uid})"
        undo = f"chown {uid} {gate}"
    else:
        write_server_config(server.image, server.volume, server.config(
            uid_range=[25000, 25999]))
        expected = f"UID {uid} fora da faixa 25000-25999 de provisioner.uid_range"
        undo = None
    before = _volume_manifest(server)
    try:
        server.run()
        wait_until(lambda: not container_running(server.name), 300, 1, "contêiner encerrado")
        code = int(docker("inspect", "-f", "{{.State.ExitCode}}", server.name).stdout)
        logs = server.logs()
        assert code == 1, logs[-2000:]
        assert expected in logs, logs[-2000:]
        assert "reconcile falhou (código 3); o Manager não sobe" in logs
        assert "sshd e Manager em execução" not in logs
        assert _volume_manifest(server) == before
    finally:
        server.remove()
        if undo:
            server.as_root(undo)
        else:
            write_server_config(server.image, server.volume, server.config())
    server.run()
    box.c = server.up()
    assert "verify: ok" in box.cli("verify").stdout
