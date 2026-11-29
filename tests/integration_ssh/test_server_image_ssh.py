"""Imagem de produção do servidor (``deploy/server``) rodando como vai para a VM.

Cada teste sobe contêineres próprios, com o entrypoint completo (``tini`` como PID 1,
preparo de ``/srv/ts``, ``migrate``, sshd e Manager supervisionados) e a lista mínima de
capacidades; o volume recebe a config do operador (modelo ``deploy/server/manager.json``, API
por TLS) e o certificado gerado como no procedimento (``tsm-manager tls init`` como root).
Conferem-se o conteúdo da imagem, o estado criado na primeira subida, a chave de host e o
``server_id`` preservados ao recriar o contêiner, as recusas de estado inválido (sem
alterar nada) e o encerramento do contêiner quando um dos processos sai ou quando a
parada é pedida.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from tests.integration.conftest import wait_until
from tests.integration_ssh.conftest import (
    AGENT,
    AGENT_PLATFORM,
    IMAGE_FILES,
    PLATFORM,
    SERVER_CONFIG,
    SERVER_CONTEXT,
    VENV,
    capability_args,
    container_running,
    derives_from,
    docker,
    repo_sha256,
    server_config,
    wait_server,
    write_server_config,
)
from tsm_client.adapters.mutagen import pins

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

KEY = "/srv/ts/ssh/ssh_host_ed25519_key"
MANAGER_IDS = "uid=19000(tsm-manager) gid=19000(tsm-manager) " \
              "groups=19000(tsm-manager),19002(tsm-readers),19003(tsm-ws)"
STATE = {
    "/srv/ts": "root:root 755 directory",
    "/srv/ts/manager": "tsm-manager:tsm-manager 700 directory",
    "/srv/ts/projects": "tsm-manager:tsm-manager 755 directory",
    "/srv/ts/ssh": "root:root 755 directory",
    "/srv/ts/etc": "root:root 755 directory",
    "/srv/ts/tls": "root:root 755 directory",
    "/srv/ts/backups": "root:root 700 directory",
    "/srv/ts/tls/ca": "root:root 700 directory",
    "/srv/ts/tls/ca/ca.key": "root:root 600 regular file",
    "/srv/ts/tls/ca.crt": "root:root 644 regular file",
    "/srv/ts/tls/server.crt": "root:root 644 regular file",
    "/srv/ts/tls/server.key": "root:tsm-manager 640 regular file",
    SERVER_CONFIG: "root:tsm-manager 640 regular file",
    KEY: "root:root 600 regular file",
    KEY + ".pub": "root:root 644 regular file",
    "/etc/tsm/provision.json": "root:root 644 regular file",
}
MANAGER_ENV = {"HOME=/home/tsm-manager", "USER=tsm-manager", "LOGNAME=tsm-manager",
               "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "PYTHONUNBUFFERED=1"}


@dataclass
class Servers:
    """Contêineres e volumes da imagem de produção criados por um teste (removidos no fim)."""

    image: str
    containers: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)

    def volume(self, config: dict | None = None, script: str = "") -> str:
        name = f"tsm-server-srv-{uuid.uuid4().hex[:8]}"
        self.volumes.append(name)
        write_server_config(self.image, name, config, script)
        return name

    def run(self, volume: str, *args: str, publish: bool = False) -> str:
        name = f"tsm-server-{uuid.uuid4().hex[:8]}"
        self.containers.append(name)
        ports = ["-p", "127.0.0.1::22"] if publish else []
        docker("run", "-d", "--platform", PLATFORM, "--name", name, *capability_args(),
               *ports, "-v", f"{volume}:/srv/ts", self.image, *args)
        return name

    def prepared(self) -> str:
        """Volume com a config e o estado de uma subida anterior (``prepare`` do entrypoint)."""
        volume = self.volume(server_config())
        docker("run", "--rm", "--platform", PLATFORM, *capability_args(), "-v",
               f"{volume}:/srv/ts", self.image, "prepare", timeout=300)
        return volume

    def as_root(self, volume: str, script: str) -> str:
        """Script como root num contêiner à parte com o volume (sem o entrypoint)."""
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint", "/bin/sh", "-v",
                      f"{volume}:/srv/ts", self.image, "-c", script, timeout=300).stdout

    def manifest(self, volume: str) -> str:
        return self.as_root(volume, "find /srv/ts -printf '%p %U:%G %m %y %s\\n' | sort; "
                                    "find /srv/ts -type f -exec sha256sum {} + | sort")

    def cleanup(self) -> None:
        for name in self.containers:
            docker("rm", "-f", name, check=False)
        for name in self.volumes:
            docker("volume", "rm", "-f", name, check=False)


@pytest.fixture
def servers(server_image) -> Iterator[Servers]:
    s = Servers(server_image)
    try:
        yield s
    finally:
        s.cleanup()


def sh(name: str, script: str, *, user: str = "root", check: bool = True):
    return docker("exec", "-u", user, name, "sh", "-c", script, check=check, timeout=300)


def logs(name: str) -> str:
    r = docker("logs", name, check=False)
    return r.stdout + r.stderr


def wait_healthy(name: str) -> None:
    wait_server(name)


def wait_exit(name: str, timeout: float = 120) -> int:
    wait_until(lambda: not container_running(name), timeout, 0.5, "contêiner encerrado")
    return int(docker("inspect", "-f", "{{.State.ExitCode}}", name).stdout.strip())


def native(args: str) -> str:
    """Linha de comando sem o prefixo do QEMU: sob emulação (binfmt), ``/proc/<pid>/cmdline``
    começa com o interpretador e o caminho do binário (na VM, nativa, não há prefixo)."""
    return re.sub(r"^/usr/bin/qemu-\S+ \S+ ", "", args)


def serve_pid(name: str) -> str:
    return sh(name, "pgrep -o -u tsm-manager -f 'tsm-manager serve'").stdout.split()[0]


def server_id(name: str) -> str:
    out = sh(name, f"{VENV}/tsm-manager migrate --config {SERVER_CONFIG}",
             user="tsm-manager").stdout
    return re.search(r"server_id (\S+)", out).group(1)


def public_key(name: str) -> tuple[str, str]:
    fields = sh(name, f"cat {KEY}.pub").stdout.split()
    return fields[0], fields[1]


# ---------------------------------------------------------------- imagem


def _requirements() -> dict[str, str]:
    pins_ = {}
    for line in (SERVER_CONTEXT / "requirements.txt").read_text("utf-8").splitlines():
        m = re.match(r"^([a-z0-9-]+)==(\S+) ", line)
        if m:
            pins_[m.group(1)] = m.group(2)
    return pins_


def test_image_has_only_the_production_pieces(server_image, manager_image):
    config = json.loads(docker("image", "inspect", "-f", "{{json .Config}}",
                               server_image).stdout)
    assert config["Entrypoint"] == ["/usr/bin/tini", "--", "/usr/local/sbin/tsm-entrypoint"]
    assert not config.get("Cmd")
    assert config["Volumes"] == {"/srv/ts": {}}
    label = config["Labels"]["org.opencontainers.image.revision"]
    assert re.fullmatch(r"[0-9a-f]{7,40}(-dirty)?", label), label

    def run(*argv: str) -> str:
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint", argv[0],
                      server_image, *argv[1:], timeout=300).stdout

    script = ("for c in socat tsm-box tsm-setup; do command -v $c || true; done; "
              "ls /etc/ssh/ssh_host_* 2>/dev/null || true; "
              "ls -A /srv/ts; test -e /etc/tsm/provision.json && echo provision; "
              "id tsm-manager; getent group tsm-devices tsm-readers tsm-ws | cut -d: -f1,3")
    out = run("/bin/sh", "-c", script).splitlines()
    assert out == [MANAGER_IDS, "tsm-devices:19001", "tsm-readers:19002", "tsm-ws:19003"], out
    expected = {path: repo_sha256(*parts) for path, parts in IMAGE_FILES.items()}
    expected[AGENT] = pins.AGENT_SHA256[AGENT_PLATFORM]
    sums = run("sha256sum", *expected).split()
    assert dict(zip(sums[1::2], sums[0::2], strict=True)) == expected
    # a venv tem exatamente as versões do lock (além do pip e dos pacotes do repositório)
    freeze = {}
    for line in run(f"{VENV}/pip", "freeze", "--all").splitlines():
        if "==" in line:
            name, version = line.split("==", 1)
            freeze[re.sub(r"[-_.]+", "-", name).lower()] = version
    freeze.pop("pip", None)
    assert freeze == _requirements()
    # a imagem de teste é a de produção mais o apoio de teste
    assert derives_from(manager_image, server_image)


# ---------------------------------------------------------------- subida


def test_first_start_prepares_the_state(servers, ssh_dir):
    volume = servers.volume(server_config())
    name = servers.run(volume, publish=True)
    wait_healthy(name)
    pid1 = native(sh(name, "tr '\\0' ' ' < /proc/1/cmdline").stdout.strip())
    assert pid1 == "/usr/bin/tini -- /usr/local/sbin/tsm-entrypoint", pid1
    procs = [re.sub(r"^(\S+ +)(.*)$", lambda m: m.group(1) + native(m.group(2)), p)
             for p in sh(name, "ps -e -o user=,args=").stdout.splitlines()]
    assert any(re.fullmatch(r"root +(sshd: )?/usr/sbin/sshd -D -e.*", p) for p in procs), procs
    assert any(re.fullmatch(r"tsm-man\S* +\S*python3? .*/tsm-manager serve --config "
                            + re.escape(SERVER_CONFIG), p) for p in procs), procs
    pid = serve_pid(name)
    status = sh(name, f"grep -E '^(Uid|Gid|Groups):' /proc/{pid}/status").stdout.split()
    assert status == ["Uid:", *["19000"] * 4, "Gid:", *["19000"] * 4,
                      "Groups:", "19000", "19002", "19003"], status
    # o root do contêiner não lê o ambiente de outro usuário (sem SYS_PTRACE)
    env = set(sh(name, f"tr '\\0' '\\n' < /proc/{pid}/environ",
                 user="tsm-manager").stdout.splitlines())
    assert env == MANAGER_ENV, env
    stat = sh(name, "stat -c '%n %U:%G %a %F' " + " ".join(STATE)).stdout.splitlines()
    assert dict(line.split(" ", 1) for line in stat) == STATE
    template = json.loads((SERVER_CONTEXT / "provision.json").read_text("utf-8"))
    assert json.loads(sh(name, "cat /etc/tsm/provision.json").stdout) == {
        **template, "projects": ["demo"], "uid_range": [20000, 29999]}
    assert sh(name, f"{VENV}/tsm-manager migrate --status --config {SERVER_CONFIG}",
              user="tsm-manager", check=False).returncode == 0
    port = docker("port", name, "22/tcp").stdout.strip().splitlines()[0].rsplit(":", 1)[1]
    keyscan = ssh_dir / "ssh-keyscan.exe"
    keyscan = keyscan if keyscan.exists() else ssh_dir / "ssh-keyscan"
    scan = subprocess.run([str(keyscan), "-p", port, "-t", "ed25519", "127.0.0.1"],
                          capture_output=True, text=True, timeout=60,
                          check=False).stdout.splitlines()
    keys = [line.split()[1:3] for line in scan if line.strip() and not line.startswith("#")]
    assert [tuple(k) for k in keys] == [public_key(name)], scan
    text = logs(name)
    assert "tsm-entrypoint: chave de host gerada em /srv/ts/ssh (SHA256:" in text
    assert "tsm-entrypoint: sshd e Manager em execução" in text


def test_recreated_container_keeps_host_key_and_server_id(servers):
    volume = servers.volume(server_config())
    first = servers.run(volume)
    wait_healthy(first)
    key, sid = public_key(first), server_id(first)
    docker("rm", "-f", first)
    second = servers.run(volume)
    wait_healthy(second)
    assert public_key(second) == key
    assert server_id(second) == sid
    text = logs(second)
    assert "chave de host gerada" not in text and "criado /srv/ts" not in text


BAD_STATES = {
    "raiz-de-outro-dono": ("chown 1000:1000 /srv/ts", "/srv/ts: esperado root:root"),
    "manager-de-root": ("chown root:root /srv/ts/manager",
                        "/srv/ts/manager: esperado dir tsm-manager:tsm-manager"),
    "projects-como-link": ("rm -rf /srv/ts/projects && ln -s /tmp /srv/ts/projects",
                           "/srv/ts/projects: esperado dir"),
    "sem-config": (f"rm {SERVER_CONFIG}", "config ausente: /srv/ts/etc/manager.json"),
    "config-gravavel-pelo-manager": (f"chown tsm-manager {SERVER_CONFIG}",
                                     "/srv/ts/etc/manager.json: esperado file root:tsm-manager"),
    "chave-sem-publica": (f"rm {KEY}.pub", "chave de host incompleta"),
    "par-que-nao-confere": (f"ssh-keygen -q -t ed25519 -N '' -f /tmp/k && "
                            f"cp /tmp/k.pub {KEY}.pub", "não corresponde à chave privada"),
    "tls-sem-certificado": ("rm /srv/ts/tls/server.crt",
                            "/srv/ts/tls/server.crt ausente; gere com 'tsm-manager tls init"),
    "chave-tls-legivel-por-todos": ("chmod 0644 /srv/ts/tls/server.key",
                                    "/srv/ts/tls/server.key: esperado file root:tsm-manager"),
    "tls-de-outro-dono": ("chown tsm-manager /srv/ts/tls",
                          "/srv/ts/tls: esperado dir root:root"),
    "backups-do-manager": ("chown tsm-manager:tsm-manager /srv/ts/backups",
                           "/srv/ts/backups: esperado dir root:root (0:0) 0700"),
    "restauracao-incompleta": ("mkdir /srv/ts/.tsm-restore-0123abcd",
                               "/srv/ts/.tsm-restore-0123abcd: restauração incompleta"),
    "banco-corrompido": ("printf lixo > /srv/ts/manager/manager.db && "
                         "chown tsm-manager:tsm-manager /srv/ts/manager/manager.db",
                         "migrate falhou"),
}


@pytest.mark.parametrize("case", sorted(BAD_STATES))
def test_bad_state_stops_the_container(servers, case):
    script, fragment = BAD_STATES[case]
    volume = servers.prepared()
    servers.as_root(volume, script)
    before = servers.manifest(volume)
    name = servers.run(volume)
    assert wait_exit(name) == 1
    text = logs(name)
    assert fragment in text, text
    assert "sshd e Manager em execução" not in text
    assert servers.manifest(volume) == before


@pytest.mark.parametrize("process", ["sshd", "manager"])
def test_container_exits_when_a_process_exits(servers, process):
    name = servers.run(servers.volume(server_config()))
    wait_healthy(name)
    target = ("pkill -KILL -o -x sshd" if process == "sshd"
              else "pkill -KILL -u tsm-manager -f 'tsm-manager serve'")
    sh(name, target)
    assert wait_exit(name, 60) == 1
    other = "manager" if process == "sshd" else "sshd"
    text = logs(name)
    assert f"tsm-entrypoint: {process} saiu (sinal 9); encerrando" in text, text
    assert f"tsm-entrypoint: {other} encerrado" in text, text


def test_stop_is_clean(servers):
    name = servers.run(servers.volume(server_config()))
    wait_healthy(name)
    start = time.monotonic()
    docker("stop", "-t", "30", name, timeout=120)
    elapsed = time.monotonic() - start
    assert int(docker("inspect", "-f", "{{.State.ExitCode}}", name).stdout.strip()) == 0
    assert elapsed < 25, elapsed
    text = logs(name)
    assert "tsm-entrypoint: sinal 15 recebido; encerrando" in text, text
    assert "tsm-entrypoint: sshd encerrado" in text and "tsm-entrypoint: manager encerrado" \
        in text, text
    print(f"\ndocker stop em {elapsed:.1f} s")
