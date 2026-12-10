"""Ensaio do procedimento do host num contêiner local com systemd e Docker (``linux/amd64``).

Antes da VM, o procedimento roda inteiro num contêiner ``ubuntu:24.04`` privilegiado com
systemd como PID 1, o Docker dentro dele (``/var/lib/docker`` e ``/var/lib/containerd`` em
volumes) e as regras do ``iptables-persistent`` no formato das da imagem da Oracle:

- ``tsm-host check`` pela entrada padrão (linha de base), ``docker`` (com ``--dry-run`` antes
  e uma segunda execução sem nada a fazer), ``install`` (``systemd-analyze verify``) e
  ``image`` a partir de um arquivo no formato do ``git archive`` com a árvore de trabalho;
- a unit sem certificado (recusa e limite de reinícios), ``tsm-server-cli tls init``, a
  subida, a API pela porta publicada, ``init-project`` e ``journalctl -u tsm-server``;
- backup pela unit, o timer, a troca do endereço SSH na config (``tsm-host config``), o
  zeramento do estado de teste (``reset-state``) e a troca do projeto depois dele, cada
  um com a volta, o rollback da imagem,
  o reload do ``netfilter-persistent`` e o reinício do ``dockerd`` com o serviço de pé;
- a restauração num host reinstalado (servidor removido com o estado, backup e chave da
  CA guardados fora dele);
- os dois ``uninstall`` e o ``check`` final igual à linha de base nos itens do procedimento.

Com ``TSM_HOST_REHEARSAL_KEEP=1``, o contêiner fica de pé depois da subida (sem os
``uninstall``), com as variáveis da suíte ``tests/remote/test_server_vm.py`` impressas; a
remoção fica a cargo de quem o manteve (``docker rm -f`` e os volumes impressos).

Exige Docker com contêineres privilegiados e acesso à internet (repositório do Docker,
Docker Hub, PyPI e a release do Mutagen no GitHub).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import ssl
import subprocess
import tarfile
import time
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tests.integration.conftest import DEMO, wait_until

pytestmark = [pytest.mark.integration, pytest.mark.timeout(3600)]

DEPLOY = REPO_ROOT / "deploy" / "server"
HOST_TOOL = DEPLOY / "tsm-host"
KEEP = os.environ.get("TSM_HOST_REHEARSAL_KEEP") == "1"
PROJECT = "vm-check"
ORACLE_RULES = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
COMMIT
"""
# itens do check que mudam sozinhos (tempo, uso de disco, rede, logs)
VOLATILE = {"relógio", "espaço", "uso", "falhas", "memória", "kernel",
            # no ensaio, os dois são volumes montados: ficam vazios, mas não somem
            "/var/lib/docker", "/var/lib/containerd"}
VOLATILE_SECTIONS = {"saída para a internet"}
world: dict = {}


def docker(*args: str, input: bytes | str | None = None, check: bool = True,
           timeout: float = 1800) -> subprocess.CompletedProcess:
    text = not isinstance(input, bytes)
    r = subprocess.run(["docker", *args], input=input, capture_output=True, text=text,
                       encoding="utf-8" if text else None, errors="replace" if text else None,
                       timeout=timeout, check=False)
    if check and r.returncode != 0:
        out = r.stdout if text else r.stdout.decode("utf-8", "replace")
        err = r.stderr if text else r.stderr.decode("utf-8", "replace")
        raise AssertionError(f"docker {' '.join(args[:4])}…: {r.returncode}\n{out}{err}")
    return r


def base_image() -> str:
    line = next(x for x in (DEPLOY / "Dockerfile").read_text("utf-8").splitlines()
                if x.startswith("FROM "))
    return line.split()[1]


def host_dockerfile() -> str:
    return (f"FROM {base_image()}\n"
            "ENV DEBIAN_FRONTEND=noninteractive\n"
            "RUN echo 'iptables-persistent iptables-persistent/autosave_v4 boolean false' "
            "| debconf-set-selections && echo 'iptables-persistent "
            "iptables-persistent/autosave_v6 boolean false' | debconf-set-selections "
            "&& apt-get update && apt-get install -y --no-install-recommends systemd "
            "systemd-sysv dbus python3 curl ca-certificates iptables iptables-persistent "
            "iproute2 procps sudo openssh-client && rm -rf /var/lib/apt/lists/* "
            "&& rm -f /usr/sbin/policy-rc.d "  # a imagem base impede iniciar serviços
            "&& mkdir -p /etc/iptables /var/log/journal "
            "&& systemctl enable netfilter-persistent "
            # unit de outro pacote com bit de execução, como as do agente da imagem da
            # Oracle: o systemd-analyze verify avisa sobre ela
            "&& printf '[Service]\\nType=oneshot\\nExecStart=/bin/true\\n' "
            "> /usr/lib/systemd/system/vendor-agent.service "
            "&& printf '[Timer]\\nOnCalendar=daily\\n[Install]\\nWantedBy=timers.target\\n' "
            "> /usr/lib/systemd/system/vendor-agent.timer "
            "&& chmod 0755 /usr/lib/systemd/system/vendor-agent.service "
            "/usr/lib/systemd/system/vendor-agent.timer "
            "&& systemctl enable vendor-agent.timer "
            "&& systemctl mask getty.target console-getty.service systemd-firstboot.service\n"
            "COPY rules.v4 /etc/iptables/rules.v4\n"
            "STOPSIGNAL SIGRTMIN+3\n"
            'CMD ["/sbin/init"]\n')


def worktree_archive(path: Path) -> tuple[str, str]:
    """Arquivo no formato do ``git archive`` (commit no cabeçalho PAX) com os arquivos
    rastreados e os novos ainda não registrados da árvore de trabalho."""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True,
                            text=True, check=True).stdout.strip()
    names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"],
                           cwd=REPO_ROOT, capture_output=True, check=True).stdout
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT,
                      pax_headers={"comment": commit}) as tar:
        for name in sorted(n.decode() for n in names.split(b"\0") if n):
            src = REPO_ROOT / name
            if not src.is_file():
                continue
            data = src.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o755 if data.startswith(b"#!") else 0o644
            tar.addfile(info, io.BytesIO(data))
    return commit, hashlib.sha256(path.read_bytes()).hexdigest()


def parse_check(text: str) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    section, key = "", ""
    for line in text.splitlines():
        if line.startswith("== "):
            section = line[3:]
        elif line.startswith("  ") and key:
            out[(section, key)] += "\n" + line
        else:
            key, _, value = line.partition(": ") if ": " in line else (line.rstrip(":"), "",
                                                                        "")
            out[(section, key)] = value
    return out


class Rehearsal:
    def __init__(self, name: str) -> None:
        self.name = name
        self.volumes = [f"{name}-docker", f"{name}-containerd"]
        self.ports: dict[int, int] = {}

    def sh(self, script: str, *, input: str | bytes | None = None, check: bool = True,
           timeout: float = 1800) -> subprocess.CompletedProcess:
        return docker("exec", "-i", self.name, "sh", "-c", script, input=input, check=check,
                      timeout=timeout)

    def tool(self, *args: str, check: bool = True, timeout: float = 1800):
        return self.sh("python3 -I /var/tmp/tsm-src/deploy/server/tsm-host "
                       + " ".join(args), check=check, timeout=timeout)

    def check(self) -> str:
        return docker("exec", "-i", self.name, "python3", "-I", "-", "check",
                      input=HOST_TOOL.read_text("utf-8")).stdout

    def active(self, unit: str) -> str:
        return self.sh(f"systemctl is-active {unit}", check=False).stdout.strip()

    def health(self, ca: Path) -> int | None:
        context = ssl.create_default_context(cafile=str(ca))
        try:
            with urllib.request.urlopen(f"https://127.0.0.1:{self.ports[443]}/health",
                                        timeout=5, context=context) as r:
                return r.status
        except OSError:
            return None

    def server_id(self, ca: Path) -> str:
        context = ssl.create_default_context(cafile=str(ca))
        with urllib.request.urlopen(f"https://127.0.0.1:{self.ports[443]}/health",
                                    timeout=5, context=context) as r:
            return json.loads(r.read())["server_id"]

    def restart(self, what: str) -> None:
        self.sh("systemctl restart tsm-server")
        wait_until(lambda: self.health(world["ca"]) == 200, 300, 2, what)

    def clear_start_limit(self) -> None:
        """O limite da unit (5 partidas em 300 s) conta também os ``start``/``restart``
        manuais; os passos seguintes do ensaio reiniciam o serviço de novo."""
        self.sh("systemctl reset-failed tsm-server")

    def cleanup(self) -> None:
        docker("rm", "-f", self.name, check=False)
        for volume in self.volumes:
            docker("volume", "rm", "-f", volume, check=False)


@pytest.fixture(scope="module")
def rehearsal(tmp_path_factory) -> Iterator[Rehearsal]:
    if docker("info", check=False, timeout=60).returncode != 0:
        pytest.skip("Docker indisponível")
    image = "tsm-host-rehearsal:amd64"
    ctx = tmp_path_factory.mktemp("host-image")
    (ctx / "Dockerfile").write_bytes(host_dockerfile().encode())
    (ctx / "rules.v4").write_bytes(ORACLE_RULES.encode())
    start = time.monotonic()
    docker("build", "--platform", "linux/amd64", "-t", image, str(ctx))
    world["host_image_s"] = round(time.monotonic() - start)
    r = Rehearsal(f"tsm-host-rehearsal-{uuid.uuid4().hex[:8]}")
    try:
        docker("run", "-d", "--platform", "linux/amd64", "--privileged", "--name", r.name,
               "--hostname", "tsm-host", "--tmpfs", "/run", "--tmpfs", "/run/lock",
               "-v", f"{r.volumes[0]}:/var/lib/docker",
               "-v", f"{r.volumes[1]}:/var/lib/containerd",
               "-p", "127.0.0.1::443", "-p", "127.0.0.1::2222", image)
        for port in (443, 2222):
            out = docker("port", r.name, f"{port}/tcp").stdout.strip().splitlines()[0]
            r.ports[port] = int(out.rsplit(":", 1)[1])

        def booted() -> bool:
            state = r.sh("systemctl is-system-running", check=False).stdout.strip()
            return state in ("running", "degraded")

        wait_until(booted, 180, 2, "systemd do ensaio")
        # como na VM: encaminhamento desligado antes do Docker, que então troca a política
        # do FORWARD para DROP ao ligá-lo
        r.sh("sysctl -w net.ipv4.ip_forward=0")
        archive = tmp_path_factory.mktemp("archive") / "tsm.tar"
        commit, digest = worktree_archive(archive)
        docker("cp", str(archive), f"{r.name}:/var/tmp/tsm.tar")
        r.sh("mkdir -p /var/tmp/tsm-src && tar -x -C /var/tmp/tsm-src -f /var/tmp/tsm.tar")
        world.update(commit=commit, digest=digest, archive=archive)
        yield r
    finally:
        if KEEP:
            print(f"\ncontêiner mantido: {r.name}; volumes: {' '.join(r.volumes)}")
        else:
            r.cleanup()


# ---------------------------------------------------------------- Docker e host


def test_check_reads_the_host_as_a_baseline(rehearsal):
    text = rehearsal.check()
    base = parse_check(text)
    assert base[("sistema", "codinome")] == "noble"
    assert base[("docker", "no PATH docker")] == "ausente"
    assert "REJECT" in base[("firewall", "rules.v4")]
    assert "netfilter-persistent" in base[("firewall", "persistência")]
    assert base[("firewall", "ip_forward")] == "0"
    world["baseline"] = base
    print(f"\ncheck: {len(base)} itens; imagem do host em {world['host_image_s']} s")


def test_docker_install_dry_run_then_real_then_idempotent(rehearsal):
    dry = rehearsal.tool("docker", "--allow-arch", "--dry-run").stdout
    assert "[dry-run] apt-get install" in dry
    assert rehearsal.sh("test -e /etc/docker/daemon.json", check=False).returncode == 1
    start = time.monotonic()
    out = rehearsal.tool("docker", "--allow-arch").stdout
    world["docker_s"] = round(time.monotonic() - start)
    assert "docker 29.10.1, live-restore, log-driver local, cgroup v2" in out, out
    assert "nada a fazer" in rehearsal.tool("docker", "--allow-arch").stdout
    record = json.loads(rehearsal.sh("cat /var/lib/tsm-host/installed.json").stdout)
    assert record["docker"]["forward_policy"]["iptables"] == "ACCEPT", record
    assert record["docker"]["ip_forward"] == "0"
    assert "-P FORWARD DROP" in rehearsal.sh("iptables -S FORWARD").stdout
    print(f"\nDocker instalado em {world['docker_s']} s: {out.splitlines()[-1]}")


def test_host_install_verifies_the_units(rehearsal):
    args = ("install", "--ssh-host", "127.0.0.1", "--ssh-port", str(rehearsal.ports[2222]),
            "--project", PROJECT, "--bind", "0.0.0.0", "--allow-arch")
    assert "[dry-run] criaria /srv/tsm/" in rehearsal.tool(*args, "--dry-run").stdout
    out = rehearsal.tool(*args).stdout
    assert "host pronto" in out, out
    assert "vendor-agent.timer is marked executable" in out, out  # aviso alheio ignorado
    assert rehearsal.sh("systemctl is-enabled tsm-server").stdout.strip() == "enabled"
    assert rehearsal.active("tsm-backup.timer") == "inactive"
    stat = rehearsal.sh("stat -c '%n %u:%g %a' /srv/tsm /srv/tsm/etc "
                        "/srv/tsm/etc/manager.json").stdout.split("\n")
    assert stat[:3] == ["/srv/tsm 0:0 755", "/srv/tsm/etc 0:0 755",
                        "/srv/tsm/etc/manager.json 0:19000 640"], stat
    env = rehearsal.sh("cat /etc/default/tsm-server").stdout
    assert "TSM_BIND=0.0.0.0" in env and env.count("--cap-add") == 7
    verify = rehearsal.sh("systemd-analyze verify /etc/systemd/system/tsm-server.service "
                          "/etc/systemd/system/tsm-backup.service "
                          "/etc/systemd/system/tsm-backup.timer 2>&1")
    assert not [line for line in verify.stdout.splitlines() if "tsm-" in line], verify.stdout


def test_image_from_the_archive(rehearsal):
    start = time.monotonic()
    out = rehearsal.tool("image", "/var/tmp/tsm.tar", "--sha256", world["digest"]).stdout
    world["image_s"] = round(time.monotonic() - start)
    tag = re.search(r"imagem em uso: ([^\s;]+)", out).group(1)
    assert tag.endswith(world["commit"][:12]), out
    label = rehearsal.sh("docker image inspect -f "
                         "'{{index .Config.Labels \"org.opencontainers.image.revision\"}}' "
                         + tag).stdout.strip()
    assert label == world["commit"]
    assert rehearsal.sh("ls /var/tmp | grep -c tsm-build", check=False).stdout.strip() == "0"
    size = rehearsal.sh(f"docker image inspect -f '{{{{.Size}}}}' {tag}").stdout.strip()
    world["tag"] = tag
    print(f"\nimagem {tag} em {world['image_s']} s, {int(size) // 2**20} MiB")


# ---------------------------------------------------------------- serviço


def test_service_refuses_without_certificate_and_stops_retrying(rehearsal):
    rehearsal.sh("systemctl start tsm-server", check=False)

    def journal() -> str:
        return rehearsal.sh("journalctl -u tsm-server --no-pager -o cat").stdout

    # o systemd 255 registra Result=exit-code e a linha abaixo ao atingir o limite
    wait_until(lambda: "Start request repeated too quickly" in journal(), 240, 3,
               "limite de reinícios da unit")
    state = rehearsal.sh("systemctl show -p ActiveState -p NRestarts tsm-server").stdout
    assert "ActiveState=failed" in state and "NRestarts=5" in state, state
    assert "tsm-manager tls init" in journal()
    print("\nsem certificado: estado recusado, 5 reinícios e a unit desiste")


def test_tls_init_and_start(rehearsal, tmp_path_factory):
    out = rehearsal.sh("tsm-server-cli tls init --ip 127.0.0.1").stdout
    assert "CA criada em /srv/ts/tls" in out, out
    ca = tmp_path_factory.mktemp("ca") / "ca.crt"
    ca.write_text(rehearsal.sh("cat /srv/tsm/tls/ca.crt").stdout, encoding="ascii")
    world["ca"] = ca
    rehearsal.sh("systemctl reset-failed tsm-server && systemctl start tsm-server")
    start = time.monotonic()
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "API pela porta publicada")
    world["start_s"] = round(time.monotonic() - start, 1)
    status = rehearsal.sh("tsm-server-cli tls status").stdout
    assert "127.0.0.1" in status, status
    journal = rehearsal.sh("journalctl -u tsm-server --no-pager -o cat").stdout
    assert "API em https://0.0.0.0:8443 (TLS)" in journal
    log_driver = rehearsal.sh("docker inspect -f '{{.HostConfig.LogConfig.Type}}' "
                              "tsm-server").stdout.strip()
    assert log_driver == "local"
    print(f"\nserviço de pé em {world['start_s']} s")


def test_init_project_from_a_host_directory(rehearsal):
    docker("cp", f"{DEMO}{os.sep}.", f"{rehearsal.name}:/var/tmp/r1")
    # a revisão inicial declara o id do projeto que vai criar
    project = json.dumps({"project_id": PROJECT, "version": 1}, indent=2) + "\n"
    rehearsal.sh("cat > /var/tmp/r1/ts-project.json", input=project)
    rehearsal.sh(f"tsm-server-cli init-project --project {PROJECT} --from /var/tmp/r1")
    assert rehearsal.sh("docker exec tsm-server sh -c 'ls /tmp | grep -c tsm-init'",
                        check=False).stdout.strip() == "0"
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    if KEEP:
        print("\nsuíte da VM contra o ensaio:\n"
              f"  TSM_REMOTE_SERVER_API=https://127.0.0.1:{rehearsal.ports[443]}\n"
              f"  TSM_REMOTE_SERVER_SSH_PORT={rehearsal.ports[2222]}\n"
              f"  TSM_REMOTE_SERVER_CA={world['ca']}\n"
              f"  TSM_REMOTE_ADMIN_DOCKER={rehearsal.name}\n"
              "  TSM_REMOTE_SERVER_BIND=0.0.0.0")


def test_backup_unit_and_timer(rehearsal):
    rehearsal.sh("systemctl start tsm-backup.service")
    listed = rehearsal.sh("ls /srv/tsm/backups").stdout.split()
    assert len([n for n in listed if n.endswith(".tar")]) == 1, listed
    out = rehearsal.tool("install", "--keep-config", "--enable-backup", "--bind", "0.0.0.0",
                         "--allow-arch").stdout
    assert "backup diário ligado" in out
    assert rehearsal.active("tsm-backup.timer") == "active"


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_ssh_address_change_and_back(rehearsal):
    port = str(rehearsal.ports[2222])

    def announced() -> tuple[str, int]:
        cfg = json.loads(rehearsal.sh("docker exec tsm-server cat /srv/ts/etc/manager.json"
                                      ).stdout)
        return cfg["ssh"]["host"], cfg["ssh"]["port"]

    dry = rehearsal.tool("config", "--ssh-host", "localhost", "--dry-run").stdout
    assert "[dry-run] gravaria /srv/tsm/etc/manager.json" in dry, dry
    assert announced() == ("127.0.0.1", int(port))
    out = rehearsal.tool("config", "--ssh-host", "localhost").stdout
    assert "ssh.host: 127.0.0.1 → localhost" in out, out
    assert rehearsal.sh("stat -c '%u:%g %a' /srv/tsm/etc/manager.json").stdout.strip() == \
        "0:19000 640"
    rehearsal.restart("subida com o endereço SSH novo")
    assert announced() == ("localhost", int(port))
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    out = rehearsal.tool("config", "--ssh-host", "127.0.0.1", "--ssh-port", port).stdout
    assert "ssh.host: localhost → 127.0.0.1" in out, out
    rehearsal.restart("subida com o endereço SSH de volta")
    assert announced() == ("127.0.0.1", int(port))
    rehearsal.clear_start_limit()


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_reset_state_starts_a_new_server_and_rolls_back(rehearsal):
    ca = world["ca"]
    before = rehearsal.server_id(ca)
    reset = ("reset-state", "--confirm", "/srv/tsm")
    refused = rehearsal.tool(*reset, check=False)
    assert refused.returncode == 3 and "ativo" in refused.stdout, refused.stdout
    rehearsal.sh("systemctl stop tsm-server")
    dry = rehearsal.tool(*reset, "--dry-run").stdout
    assert "[dry-run] moveria /srv/tsm/manager para /var/lib/tsm-host/reset-" in dry, dry
    assert rehearsal.sh("test -d /srv/tsm/manager", check=False).returncode == 0
    out = rehearsal.tool(*reset).stdout
    moved = re.search(r"/var/lib/tsm-host/reset-\d{8}T\d{6}Z", out).group(0)
    assert rehearsal.sh("ls /srv/tsm").stdout.split() == ["backups", "etc", "ssh", "tls"]
    assert rehearsal.sh(f"stat -c '%u:%g %a' {moved}").stdout.strip() == "0:0 700"
    start = time.monotonic()
    rehearsal.sh("systemctl start tsm-server")
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "subida com o estado zerado")
    world["reset_start_s"] = round(time.monotonic() - start, 1)
    fresh = rehearsal.server_id(ca)
    assert fresh != before
    rehearsal.sh(f"tsm-server-cli init-project --project {PROJECT} --from /var/tmp/r1")
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    rehearsal.sh("systemctl stop tsm-server")
    time.sleep(1)  # outro segundo: o diretório do estado recém-criado tem outro nome
    out = rehearsal.tool(*reset, "--from", moved).stdout
    assert f"estado de {moved} devolvido a /srv/tsm" in out, out
    newer = re.search(r"/var/lib/tsm-host/reset-\d{8}T\d{6}Z", out).group(0)
    assert newer != moved
    stat = rehearsal.sh("stat -c '%n %u:%g %a' /srv/tsm/manager /srv/tsm/projects").stdout
    assert stat.split("\n")[:2] == ["/srv/tsm/manager 19000:19000 700",
                                     "/srv/tsm/projects 19000:19000 755"], stat
    record = json.loads(rehearsal.sh("cat /var/lib/tsm-host/installed.json").stdout)
    assert record["host"]["resets"] == [newer], record
    rehearsal.sh("systemctl start tsm-server")
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "subida com o estado de volta")
    assert rehearsal.server_id(ca) == before
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    rehearsal.clear_start_limit()
    print(f"\nestado zerado: server_id novo, subida em {world['reset_start_s']} s; volta com "
          "o server_id original")


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_project_change_after_reset_and_back(rehearsal):
    """Troca do projeto de teste por outro, com regras: recusada com o serviço ativo e com o
    estado do projeto antigo no lugar; depois do reset-state, o projeto novo sobe, recebe a
    revisão inicial e o verify passa; a volta restaura o projeto e o estado anteriores."""
    ca = world["ca"]
    before = rehearsal.server_id(ca)
    switch = ("config", "--project", "outro", "--allow", "data/")
    refused = rehearsal.tool(*switch, check=False)
    assert refused.returncode == 3 and "ativo" in refused.stdout, refused.stdout
    rehearsal.sh("systemctl stop tsm-server")
    refused = rehearsal.tool(*switch, check=False)
    assert refused.returncode == 3 and "o projeto vm-check tem estado" in refused.stdout, \
        refused.stdout
    out = rehearsal.tool("reset-state", "--confirm", "/srv/tsm").stdout
    moved = re.search(r"/var/lib/tsm-host/reset-\d{8}T\d{6}Z", out).group(0)
    out = rehearsal.tool(*switch).stdout
    assert "projetos: vm-check → outro (allow: data/)" in out, out
    assert "desfazer: tsm-host config --project vm-check" in out, out
    rehearsal.sh("systemctl start tsm-server")
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "subida com o projeto novo")
    rehearsal.sh("rm -rf /var/tmp/r2 && cp -a /var/tmp/r1 /var/tmp/r2")
    project = json.dumps({"project_id": "outro", "version": 1}, indent=2) + "\n"
    rehearsal.sh("cat > /var/tmp/r2/ts-project.json", input=project)
    assert "outro: r1" in rehearsal.sh(
        "tsm-server-cli init-project --project outro --from /var/tmp/r2").stdout
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    cfg = json.loads(rehearsal.sh("docker exec tsm-server cat /srv/ts/etc/manager.json").stdout)
    assert cfg["projects"] == [{"id": "outro", "rules": {"allow": ["data/"], "ignore": []}}]

    rehearsal.sh("systemctl stop tsm-server")
    # a volta na ordem inversa: com o estado do projeto novo no lugar, a troca é recusada
    refused = rehearsal.tool("config", "--project", "vm-check", check=False)
    assert refused.returncode == 3 and "o projeto outro tem estado" in refused.stdout, \
        refused.stdout
    time.sleep(1)  # outro segundo: o diretório do estado recém-criado tem outro nome
    rehearsal.tool("reset-state", "--confirm", "/srv/tsm", "--from", moved)
    rehearsal.tool("config", "--project", "vm-check")
    rehearsal.sh("systemctl start tsm-server")
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "subida com o projeto de volta")
    assert rehearsal.server_id(ca) == before
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    rehearsal.sh("rm -rf /var/tmp/r2")
    rehearsal.clear_start_limit()
    print("\nprojeto trocado depois do reset-state e de volta, com o server_id original")


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_image_rollback(rehearsal, tmp_path):
    other = "f" * 40
    archive = tmp_path / "outro.tar"
    with tarfile.open(world["archive"]) as src, tarfile.open(
            archive, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": other}) as dst:
        for member in src.getmembers():
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    docker("cp", str(archive), f"{rehearsal.name}:/var/tmp/outro.tar")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    rehearsal.tool("image", "/var/tmp/outro.tar", "--sha256", digest)
    rehearsal.sh("systemctl restart tsm-server")
    wait_until(lambda: rehearsal.health(world["ca"]) == 200, 300, 2, "imagem nova")
    assert rehearsal.sh("docker inspect -f '{{.Config.Image}}' tsm-server").stdout.strip(
        ).endswith("ffffffffffff")
    rehearsal.tool("image", "--use-previous")
    rehearsal.sh("systemctl restart tsm-server")
    wait_until(lambda: rehearsal.health(world["ca"]) == 200, 300, 2, "imagem anterior")
    assert rehearsal.sh("docker inspect -f '{{.Config.Image}}' tsm-server").stdout.strip(
        ) == world["tag"]


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_netfilter_reload_and_docker_restart(rehearsal):
    def dnat() -> int:
        nat = rehearsal.sh("iptables -t nat -S").stdout
        return len([x for x in nat.splitlines()
                    if "DNAT" in x and re.search(r"--dport (443|2222)\b", x)])

    assert dnat() == 2
    rehearsal.sh("netfilter-persistent reload")
    after_reload = dnat()
    alive = rehearsal.health(world["ca"]) == 200
    print(f"\nnetfilter-persistent reload: DNAT do Docker {after_reload}/2, API "
          f"{'responde' if alive else 'não responde'}")
    world["reload"] = (after_reload, alive)

    def container() -> str:
        return rehearsal.sh("docker inspect -f '{{.Id}} {{.State.StartedAt}}' tsm-server"
                            ).stdout.strip()

    before = container()
    start = time.monotonic()
    rehearsal.sh("systemctl restart docker")
    wait_until(lambda: rehearsal.health(world["ca"]) == 200, 300, 2, "API depois do dockerd")
    world["docker_restart_s"] = round(time.monotonic() - start, 1)
    assert dnat() == 2
    restarts = rehearsal.sh("systemctl show -p NRestarts tsm-server").stdout.strip()
    same = container() == before
    world["docker_restart_kept"] = same
    print(f"reinício do dockerd: API de volta em {world['docker_restart_s']} s ({restarts}; "
          f"contêiner {'mantido' if same else 'recriado'})")


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_restore_on_a_reinstalled_host(rehearsal):
    """Perda do host: backup e chave da CA guardados fora de ``/srv/tsm``, servidor removido
    com o estado, instalação e imagem de novo, ``/srv/tsm`` esvaziado, ``restore``, chave da
    CA de volta e subida com o mesmo ``server_id``, certificado e chave de host SSH."""
    ca = world["ca"]
    port = str(rehearsal.ports[2222])
    before = rehearsal.server_id(ca)
    identity = ("sha256sum /srv/tsm/tls/ca.crt /srv/tsm/tls/server.crt "
                "/srv/tsm/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f1")
    keys = rehearsal.sh(identity).stdout
    rehearsal.sh("systemctl start tsm-backup.service")
    name = rehearsal.sh("ls -t /srv/tsm/backups | grep '[.]tar$' | head -1").stdout.strip()
    rehearsal.sh("mkdir -m 700 /var/tmp/copia && cp -p /srv/tsm/backups/" + name
                 + " /srv/tsm/backups/" + name + ".sha256 /srv/tsm/tls/ca/ca.key /var/tmp/copia/")

    rehearsal.sh("systemctl stop tsm-server")
    out = rehearsal.tool("uninstall", "host", "--remove-state", "--confirm", "/srv/tsm").stdout
    assert "servidor removido" in out, out
    assert rehearsal.sh("test -e /srv/tsm", check=False).returncode == 1

    start = time.monotonic()
    rehearsal.tool("install", "--ssh-host", "127.0.0.1", "--ssh-port", port, "--project",
                   PROJECT, "--bind", "0.0.0.0", "--allow-arch")
    rehearsal.tool("image", "/var/tmp/tsm.tar", "--sha256", world["digest"])
    archive = "/var/tmp/copia/" + name
    refused = rehearsal.sh(f"tsm-server-cli restore {archive}", check=False)
    assert refused.returncode == 3 and "não está vazio" in refused.stderr, refused
    # a config do install é a de um servidor novo: a do backup entra no lugar dela
    rehearsal.sh("rm /srv/tsm/etc/manager.json && rmdir /srv/tsm/etc")
    checked = rehearsal.sh(f"tsm-server-cli restore {archive} --check").stdout
    assert f"server_id {before}" in checked and "nada gravado (--check)" in checked, checked
    out = rehearsal.sh(f"tsm-server-cli restore {archive}").stdout
    assert f"server_id {before}" in out and "restaurado em /srv/ts" in out, out
    rehearsal.sh("install -d -m 700 -o root -g root /srv/tsm/tls/ca && install -m 600 -o root "
                 "-g root /var/tmp/copia/ca.key /srv/tsm/tls/ca/ca.key")
    assert "backup diário ligado" in rehearsal.tool(
        "install", "--keep-config", "--enable-backup", "--bind", "0.0.0.0", "--allow-arch").stdout
    stat = rehearsal.sh("stat -c '%n %u:%g %a' /srv/tsm /srv/tsm/etc/manager.json "
                        "/srv/tsm/tls/ca/ca.key").stdout.split("\n")
    assert stat[:3] == ["/srv/tsm 0:0 755", "/srv/tsm/etc/manager.json 0:19000 640",
                        "/srv/tsm/tls/ca/ca.key 0:0 600"], stat
    rehearsal.sh("systemctl reset-failed tsm-server && systemctl start tsm-server")
    wait_until(lambda: rehearsal.health(ca) == 200, 300, 2, "subida depois da restauração")
    world["restore_s"] = round(time.monotonic() - start)
    assert rehearsal.server_id(ca) == before
    assert rehearsal.sh(identity).stdout == keys
    assert "verify: ok" in rehearsal.sh("tsm-server-cli verify").stdout
    assert rehearsal.active("tsm-backup.timer") == "active"
    rehearsal.sh("rm -rf /var/tmp/copia")
    rehearsal.clear_start_limit()
    print(f"\nhost reinstalado e restaurado em {world['restore_s']} s, mesmo server_id")


# ---------------------------------------------------------------- desinstalação


@pytest.mark.skipif(KEEP, reason="ensaio mantido de pé")
def test_uninstall_returns_to_the_baseline(rehearsal):
    assert rehearsal.tool("uninstall", "docker", check=False).returncode == 3
    out = rehearsal.tool("uninstall", "host", "--remove-state", "--confirm", "/srv/tsm").stdout
    assert "servidor removido" in out, out
    assert rehearsal.sh("test -e /srv/tsm", check=False).returncode == 1
    assert rehearsal.sh("ls /var/lib/tsm-host").stdout.split() == ["installed.json"]
    out = rehearsal.tool("uninstall", "docker").stdout
    assert "Docker removido" in out, out
    final = parse_check(rehearsal.check())
    base = world["baseline"]
    diff = {k: (base.get(k), final.get(k)) for k in set(base) | set(final)
            if k[1] not in VOLATILE and k[0] not in VOLATILE_SECTIONS
            and base.get(k) != final.get(k)}
    assert not diff, json.dumps({f"{s}/{k}": v for (s, k), v in diff.items()}, indent=1,
                                ensure_ascii=False)
