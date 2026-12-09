"""Integração SSH: Mutagen + OpenSSH reais contra contêineres ``linux/arm64``.

- Imagem ``tests/fixtures/sshd`` (transporte): contas tsm-dev-a, tsm-dev-b, tsm-manager;
  shell de auditoria; /srv/ts em volume nomeado, outro filesystem que /home.
- Imagem do servidor (``deploy/server``): sshd das contas de dispositivo, helper sob sudo,
  gate, agente, Manager e ``tsm-entrypoint``, como vai para a VM.
- Imagem ``tests/fixtures/manager``, derivada da do servidor: só acrescenta os relays
  ``socat`` de teste para a API (um por PC) e o ``tsm-box`` (sshd pela preparação do
  entrypoint, Manager controlado pelos testes, reset entre suítes).
- O Client usa HOME gerenciado (config SSH, known_hosts fixado, chave por dispositivo) e
  o OpenSSH do Git for Windows via ``MUTAGEN_SSH_PATH``. O ``~/.ssh`` pessoal é conferido
  por hash antes e depois de toda a sessão de testes.
- A chave de host vem de ``docker exec`` (canal local confiável), nunca de TOFU.

Variáveis:
  TSM_SSH_PLATFORM          plataforma do contêiner (padrão linux/arm64; linux/amd64 = ciclo
                            rápido)
  TSM_SSH_PATH              diretório do ssh (padrão C:/Program Files/Git/usr/bin)
  TSM_REBUILD_MANAGER_IMAGE reconstrói a imagem do servidor e a de teste
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tests.integration.conftest import (
    DEMO,
    Pc,
    _mutagen_temporaries,
    _outside_snapshot,
    pc_config,
    wait_until,
)
from tsm_client.adapters.mutagen import pins
from tsm_client.rules import IgnoreMatcher, ProjectRules

PLATFORM = os.environ.get("TSM_SSH_PLATFORM", "linux/arm64")
SSH_DIR = Path(os.environ.get("TSM_SSH_PATH", r"C:\Program Files\Git\usr\bin"))
IMAGE = f"tsm-sshd-test:{PLATFORM.split('/')[-1]}"
SSHD_CONTEXT = REPO_ROOT / "tests" / "fixtures" / "sshd"
REMOTE_PROJECT = "/srv/ts/projects/demo"
DEVS = {"pcA": ("tsm-dev-a", "dev-a", "tsm-test-a"), "pcB": ("tsm-dev-b", "dev-b", "tsm-test-b")}


def docker(*args: str, input: str | None = None, check: bool = True,
           timeout: float = 120) -> subprocess.CompletedProcess[str]:
    # bytes na entrada: em modo texto o Windows converteria "\n" em "\r\n" (scripts sh quebram)
    raw = subprocess.run(["docker", *args], input=input.encode() if input is not None else None,
                         capture_output=True, timeout=timeout, check=False)
    proc = subprocess.CompletedProcess(
        raw.args, raw.returncode,
        raw.stdout.decode("utf-8", "replace").replace("\r\n", "\n"),
        raw.stderr.decode("utf-8", "replace").replace("\r\n", "\n"),
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} falhou: {proc.stderr.strip()}")
    return proc


@dataclass
class Container:
    name: str
    volume: str
    port: int
    host_keys: list[str]
    ssh_host: str = "127.0.0.1"  # endereço do sshd para os PCs (o ``ssh.host`` da config)

    def sh(self, script: str, *, user: str = "root", input: str | None = None,
           check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess[str]:
        return docker("exec", "-i", "-u", user, self.name, "sh", "-c", script, input=input,
                      check=check, timeout=timeout)

    def setup(self, *args: str, input: str | None = None) -> None:
        self.sh("tsm-setup " + " ".join(args), input=input)

    def manifest(self, path: str, *, user: str = "root") -> dict[str, str]:
        """Manifesto remoto no mesmo formato de ``treehash.manifest`` (links como 'link')."""
        script = (
            f"cd '{path}' || exit 3; "
            "find . -mindepth 1 -type d -printf 'd\\t%P\\n'; "
            "find . -mindepth 1 -type l -printf 'l\\t%P\\n'; "
            "find . -mindepth 1 -type f -exec sha256sum {} +"
        )
        out = self.sh(script, user=user).stdout
        m: dict[str, str] = {}
        for line in out.splitlines():
            if line.startswith("d\t"):
                m[line[2:]] = "dir"
            elif line.startswith("l\t"):
                m[line[2:]] = "link"
            elif line.strip():
                digest, rel = line.split("  ", 1)
                m[rel.removeprefix("./")] = digest
        return dict(sorted(m.items()))

    def read(self, path: str, *, user: str = "root") -> str:
        return self.sh(f"cat '{path}'", user=user).stdout

    def audit_log(self) -> list[str]:
        return self.sh("cat /var/log/tsm-audit.log").stdout.splitlines()


def filter_manifest(m: dict[str, str], matcher: IgnoreMatcher) -> dict[str, str]:
    return {k: v for k, v in m.items() if not matcher.is_ignored(k, v == "dir")}


@pytest.fixture(scope="session")
def ssh_dir() -> Path:
    if not (SSH_DIR / "ssh.exe").is_file() and not (SSH_DIR / "ssh").is_file():
        pytest.fail(f"OpenSSH não encontrado em {SSH_DIR} (defina TSM_SSH_PATH)")
    return SSH_DIR


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    if not root.exists():
        return "ausente"
    for p in sorted(root.rglob("*")):
        h.update(str(p.relative_to(root)).encode())
        if p.is_file():
            h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


@pytest.fixture(scope="session", autouse=True)
def personal_ssh_untouched() -> Iterator[None]:
    """O ~/.ssh pessoal fica idêntico durante toda a sessão de testes."""
    personal = Path.home() / ".ssh"
    before = _tree_hash(personal)
    yield
    assert _tree_hash(personal) == before, "o ~/.ssh pessoal foi alterado"


@pytest.fixture(scope="session")
def sshd() -> Iterator[Container]:
    if docker("info", check=False, timeout=60).returncode != 0:
        pytest.fail("Docker indisponível: os testes SSH dependem dele")
    if docker("image", "inspect", IMAGE, check=False).returncode != 0:
        docker("build", "--platform", PLATFORM, "-t", IMAGE, str(SSHD_CONTEXT), timeout=1800)
    suffix = uuid.uuid4().hex[:8]
    name, volume = f"tsm-sshd-{suffix}", f"tsm-srv-{suffix}"
    docker("run", "-d", "--platform", PLATFORM, "--name", name, "--hostname", "tsm-sshd",
           "-p", "127.0.0.1::22", "-v", f"{volume}:/srv/ts", IMAGE)
    try:
        docker("cp", f"{DEMO}{os.sep}.", f"{name}:/opt/demo")
        wait_until(lambda: docker("exec", name, "pgrep", "-x", "sshd", check=False).returncode == 0,
                   60, 0.5, "sshd no contêiner")
        port = int(docker("port", name, "22/tcp").stdout.strip().splitlines()[0].rsplit(":", 1)[1])
        keys = docker("exec", name, "sh", "-c", "cat /etc/ssh/ssh_host_*_key.pub").stdout
        arch = docker("exec", name, "uname", "-m").stdout.strip()
        expected = {"linux/arm64": "aarch64", "linux/amd64": "x86_64"}.get(PLATFORM)
        assert arch == expected, f"contêiner em {arch}, esperado {expected}"
        yield Container(name, volume, port, [k for k in keys.splitlines() if k.strip()])
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", volume, check=False)


def ssh_config(alias: str, user: str, port: int, key_name: str) -> str:
    return f"""Host {alias}
  HostName 127.0.0.1
  Port {port}
  User {user}
  IdentityFile ~/.ssh/{key_name}
  IdentitiesOnly yes
  UserKnownHostsFile ~/.ssh/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  BatchMode yes
  PreferredAuthentications publickey
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  ForwardAgent no
  ForwardX11 no
  ClearAllForwardings yes
  RequestTTY no
  ControlMaster no
"""


def make_ssh_home(home: Path, container: Container, ssh_dir: Path, *, user: str,
                  alias: str) -> Path:
    """HOME gerenciado: config, known_hosts fixado e chave Ed25519 do dispositivo."""
    dot = home / ".ssh"
    dot.mkdir(parents=True)
    key_name = f"id_ed25519_{user.replace('-', '_')}"
    keygen = ssh_dir / ("ssh-keygen.exe" if (ssh_dir / "ssh-keygen.exe").exists() else "ssh-keygen")
    subprocess.run([str(keygen), "-q", "-t", "ed25519", "-N", "", "-C", f"{user}@tsm-test",
                    "-f", str(dot / key_name)], check=True, capture_output=True)
    (dot / "config").write_text(ssh_config(alias, user, container.port, key_name), encoding="utf-8")
    known = "".join(f"[127.0.0.1]:{container.port} {' '.join(k.split()[:2])}\n"
                    for k in container.host_keys)
    (dot / "known_hosts").write_text(known, encoding="utf-8")
    container.setup("authorize", user, input=(dot / f"{key_name}.pub").read_text())
    return home


@dataclass
class SshLayout:
    root: Path
    container: Container
    pcs: dict[str, Pc] = field(default_factory=dict)
    extra_roots: list[Path] = field(default_factory=list)

    @property
    def a(self) -> Pc:
        return self.pcs["pcA"]

    @property
    def b(self) -> Pc:
        return self.pcs["pcB"]

    @staticmethod
    def workspace(dev: str) -> str:
        return f"{REMOTE_PROJECT}/workspaces/{dev}"

    shared = f"{REMOTE_PROJECT}/shared"

    def mutable_roots(self) -> list[Path]:
        roots: list[Path] = list(self.extra_roots)
        for pc in self.pcs.values():
            roots += [pc.work, pc.cache, pc.data_dir]
            if pc.ssh_home:
                roots.append(pc.ssh_home)
        return roots

    def matcher(self) -> IgnoreMatcher:
        return self.a.matcher


@pytest.fixture
def ssh_layout(tmp_path, sshd, mutagen_exe, ssh_dir) -> Iterator[SshLayout]:
    sshd.setup("restore-host-keys")
    sshd.setup("reset")
    lay = SshLayout(tmp_path, sshd)
    sentinel = tmp_path / "sentinel"
    sentinel.mkdir()
    (sentinel / "secret.txt").write_text("sentinela\n", encoding="utf-8")
    rules = ProjectRules()
    for pc_name, (user, dev, alias) in DEVS.items():
        pc_root = tmp_path / pc_name
        shutil.copytree(DEMO, pc_root / "work")
        home = make_ssh_home(pc_root / "ssh-home", sshd, ssh_dir, user=user, alias=alias)
        cfg = pc_config(pc_root, exe=mutagen_exe, binding=f"demo-{pc_name.lower()}",
                        workspace=f"{alias}:{SshLayout.workspace(dev)}",
                        shared=f"{alias}:{SshLayout.shared}", rules=rules,
                        ssh_path=ssh_dir, ssh_home=home)
        lay.pcs[pc_name] = Pc(pc_name, pc_root, cfg, rules, mutagen_exe,
                              pc_root / "mutagen-data", ssh_path=ssh_dir, ssh_home=home)
    before = _outside_snapshot(tmp_path, lay.mutable_roots())
    remote_before = sshd.manifest(f"{REMOTE_PROJECT}/history")
    yield lay
    for pc in lay.pcs.values():
        pc.adapter.daemon_stop()
    assert _outside_snapshot(tmp_path, lay.mutable_roots()) == before, "SSH: conteúdo fora das raízes mudou"
    for pc in lay.pcs.values():
        assert _mutagen_temporaries(pc.work) == []
    assert sshd.manifest(f"{REMOTE_PROJECT}/history") == remote_before


def timed(fn) -> float:
    start = time.monotonic()
    fn()
    return time.monotonic() - start


SERVER_IMAGE = f"tsm-server-test:{PLATFORM.split('/')[-1]}"
SERVER_CONTEXT = REPO_ROOT / "deploy" / "server"
MANAGER_IMAGE = f"tsm-manager-test:{PLATFORM.split('/')[-1]}"
MANAGER_CONTEXT = REPO_ROOT / "tests" / "fixtures" / "manager"
VENV = "/opt/tsm-venv/bin"
HELPER = "/usr/local/libexec/tsm-provision"
GATE = "/usr/local/libexec/tsm-ssh-gate"
AGENT = "/usr/local/lib/tsm/mutagen-agent"
ENTRYPOINT = "/usr/local/sbin/tsm-entrypoint"
HOST_KEYS = "/srv/ts/ssh"
AGENT_PLATFORM = PLATFORM.replace("/", "_")
# Arquivos da imagem conferidos por hash contra o repositório em cada contêiner.
IMAGE_FILES = {
    HELPER: ("server", "helper", "tsm-provision"),
    GATE: ("server", "helper", "tsm-ssh-gate"),
    ENTRYPOINT: ("deploy", "server", "tsm-entrypoint"),
    "/etc/ssh/sshd_config": ("deploy", "server", "sshd_config"),
    "/etc/sudoers.d/tsm-provision": ("deploy", "server", "sudoers"),
    "/usr/local/share/tsm/provision.json": ("deploy", "server", "provision.json"),
}
# Tempo de cada build feito nesta sessão (mostrado no resumo do pytest).
BUILD_SECONDS: dict[str, float] = {}


def read_capabilities(path: Path = SERVER_CONTEXT / "capabilities") -> tuple[str, ...]:
    """Lista de capacidades do contêiner (fonte única em ``deploy/server/capabilities``)."""
    names = []
    for line in path.read_text("utf-8").splitlines():
        name = line.split("#", 1)[0].strip()
        if name:
            names.append(name)
    return tuple(names)


# Capacidades do contêiner do servidor: --cap-drop ALL e só estas (cada uma sustenta um
# passo do entrypoint, do sshd, do sudo ou do helper; test_capabilities_ssh.py confere).
CONTAINER_CAPABILITIES = read_capabilities()


def capability_args(capabilities=CONTAINER_CAPABILITIES) -> list[str]:
    """Argumentos do ``docker run``: nenhuma capacidade além da lista; sshd na porta 22 sem
    ``NET_BIND_SERVICE`` (o sysctl é explícito para não depender do padrão do daemon)."""
    args = ["--cap-drop", "ALL", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0"]
    for cap in sorted(capabilities):
        args += ["--cap-add", cap]
    return args


def _fetch_script():
    spec = importlib.util.spec_from_file_location("fetch_mutagen_script",
                                                  REPO_ROOT / "scripts" / "fetch_mutagen.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def agent_bundle() -> Path:
    """Pacote de agentes do Mutagen fixado em ``.tools`` (``scripts/fetch_mutagen.py``)."""
    root = pins.find_tools_root(REPO_ROOT)
    bundle = pins.install_dir(root) / pins.AGENT_BUNDLE_NAME if root else None
    if bundle is None or not bundle.is_file():
        pytest.fail("Mutagen fixado ausente: rode 'python scripts/fetch_mutagen.py'")
    return bundle


def repo_sha256(*parts: str) -> str:
    return hashlib.sha256(REPO_ROOT.joinpath(*parts).read_bytes()).hexdigest()


def revision() -> str:
    """Commit da árvore de trabalho, com ``-dirty`` se houver mudança não registrada."""
    r = subprocess.run(["git", "describe", "--always", "--dirty"], cwd=REPO_ROOT,
                       capture_output=True, text=True, check=False)
    return r.stdout.strip() or "unknown"


def server_context(ctx: Path) -> None:
    """Contexto do build da imagem do servidor: a árvore do repositório (``common/``,
    ``server/``, ``deploy/server/``) e o agente extraído do pacote fixado, como na VM."""
    ign = shutil.ignore_patterns("*.egg-info", "__pycache__", "build", "dist")
    shutil.copytree(REPO_ROOT / "common", ctx / "common", ignore=ign)
    shutil.copytree(REPO_ROOT / "server", ctx / "server", ignore=ign)
    shutil.copytree(SERVER_CONTEXT, ctx / "deploy" / "server", ignore=ign)
    _fetch_script().write_agent(agent_bundle(), AGENT_PLATFORM,
                                ctx / "agent" / "mutagen-agent")


def image_exists(tag: str) -> bool:
    return docker("image", "inspect", tag, check=False).returncode == 0


def layers(tag: str) -> list[str]:
    return json.loads(docker("image", "inspect", "-f", "{{json .RootFS.Layers}}",
                             tag).stdout)


def derives_from(child: str, base: str) -> bool:
    """A imagem ``child`` foi construída sobre ``base`` (camadas de ``base`` no começo)."""
    base_layers = layers(base)
    return layers(child)[:len(base_layers)] == base_layers


def _timed_build(label: str, *args: str) -> None:
    start = time.monotonic()
    docker("build", "--platform", PLATFORM, *args, timeout=3600)
    BUILD_SECONDS[label] = time.monotonic() - start


def pytest_terminal_summary(terminalreporter) -> None:
    for label, seconds in BUILD_SECONDS.items():
        terminalreporter.write_line(f"build da imagem {label}: {seconds:.0f} s")


@pytest.fixture(scope="session")
def server_image() -> str:
    """Imagem de produção (``deploy/server/Dockerfile``), construída a partir do repositório."""
    if image_exists(SERVER_IMAGE) and not os.environ.get("TSM_REBUILD_MANAGER_IMAGE"):
        return SERVER_IMAGE
    with tempfile.TemporaryDirectory(prefix="tsm-server-ctx-") as ctx:
        server_context(Path(ctx))
        _timed_build(SERVER_IMAGE, "-f", str(Path(ctx) / "deploy" / "server" / "Dockerfile"),
                     "--build-arg", f"AGENT_SHA256={pins.AGENT_SHA256[AGENT_PLATFORM]}",
                     "--build-arg", f"REVISION={revision()}", "-t", SERVER_IMAGE, ctx)
    return SERVER_IMAGE


@pytest.fixture(scope="session")
def manager_image(server_image) -> str:
    """Imagem de teste: a do servidor mais o apoio de teste (``tests/fixtures/manager``)."""
    if (image_exists(MANAGER_IMAGE) and SERVER_IMAGE not in BUILD_SECONDS
            and derives_from(MANAGER_IMAGE, server_image)):
        return MANAGER_IMAGE
    _timed_build(MANAGER_IMAGE, "--build-arg", f"BASE_IMAGE={server_image}",
                 "-t", MANAGER_IMAGE, str(MANAGER_CONTEXT))
    return MANAGER_IMAGE


def check_image_files(name: str) -> None:
    """Helper, gate, entrypoint e configs = repositório; agente = hash fixado."""
    expected = {path: repo_sha256(*parts) for path, parts in IMAGE_FILES.items()}
    expected[AGENT] = pins.AGENT_SHA256[AGENT_PLATFORM]
    out = docker("exec", name, "sha256sum", *expected).stdout.split()
    installed = dict(zip(out[1::2], out[0::2], strict=True))
    assert installed == expected, ("arquivos da imagem diferem do repositório: "
                                   "reconstrua com TSM_REBUILD_MANAGER_IMAGE=1")


def host_keys_of(name: str) -> list[str]:
    keys = docker("exec", name, "sh", "-c", f"cat {HOST_KEYS}/ssh_host_*_key.pub").stdout
    return [k for k in keys.splitlines() if k.strip()]


API_PORT = 8740
TLS_API_PORT = 8443  # api.port do modelo deploy/server/manager.json
SERVER_CONFIG = "/srv/ts/etc/manager.json"


def server_config() -> dict:
    """Modelo de produção da config do Manager (``deploy/server/manager.json``)."""
    return json.loads((SERVER_CONTEXT / "manager.json").read_text("utf-8"))


def write_server_config(image: str, volume: str, config: dict | None = None,
                        script: str = "", *, tls_ip: str | None = "127.0.0.1") -> None:
    """Grava no volume só a entrada do operador (``etc/manager.json``, root:tsm-manager
    0640), num contêiner à parte; o resto do estado fica com o entrypoint. Com TLS na config
    e ``tls_ip``, gera a CA e o certificado como o operador (``tsm-manager tls init`` como
    root). ``script`` roda depois, como root, para montar estados de teste."""
    cmd = "install -d -o root -g root -m 0755 /srv/ts/etc"
    if config is not None:
        cmd += (f" && cat > {SERVER_CONFIG} && chown root:tsm-manager {SERVER_CONFIG}"
                f" && chmod 0640 {SERVER_CONFIG}")
        if tls_ip and "tls_cert" in (config.get("api") or {}):
            cmd += (f" && {VENV}/tsm-manager tls init --config {SERVER_CONFIG} --ip {tls_ip}"
                    " > /dev/null")
    if script:
        cmd += f" && {script}"
    docker("run", "--rm", "-i", "--platform", PLATFORM, "--entrypoint", "/bin/sh", "-v",
           f"{volume}:/srv/ts", image, "-c", cmd,
           input=json.dumps(config) if config is not None else "", timeout=300)


def container_running(name: str) -> bool:
    return docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "true"


def server_healthy(name: str) -> bool:
    """``/health`` do Manager respondendo dentro do contêiner; o contêiner que saiu falha."""
    if not container_running(name):
        logs = docker("logs", name, check=False)
        raise RuntimeError("contêiner encerrou:\n" + (logs.stdout + logs.stderr)[-2000:])
    # HTTP no loopback (config sem TLS) ou HTTPS na porta da API do modelo; só se está no
    # ar: o certificado é conferido pelos testes de TLS
    probe = ("import ssl, urllib.request\n"
             "try:\n"
             f"    urllib.request.urlopen('http://127.0.0.1:{API_PORT}/health', timeout=2)\n"
             "except OSError:\n"
             "    urllib.request.urlopen("
             f"'https://127.0.0.1:{TLS_API_PORT}/health', timeout=2, "
             "context=ssl._create_unverified_context())\n")
    return docker("exec", name, "python3", "-c", probe, check=False).returncode == 0


def wait_server(name: str, timeout: float = 300) -> None:
    """Espera o ``/health``; falha logo (com o fim do log) se o contêiner encerrar."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if server_healthy(name):
            return
        time.sleep(1)
    raise AssertionError(f"tempo esgotado esperando a subida de {name}")


RELAY_PORT = 8741
# Relays por PC: porta 8750+N do contêiner → 127.0.0.1:8740 saindo de 127.0.0.(50+N).
PC_RELAYS = 8


def pc_relay_port(n: int) -> int:
    return 8750 + n


def pc_relay_source(n: int) -> str:
    return f"127.0.0.{50 + n}"


# ---------------------------------------------------------------- contêiner com Manager


@dataclass
class MgrContainer(Container):
    api_port: int = 0
    pc_ports: dict[int, int] = field(default_factory=dict)

    def manager(self, *args: str, check: bool = True):
        return self.sh(f"{VENV}/tsm-manager " + " ".join(args), user="tsm-manager",
                       check=check, timeout=600)

    def reset(self) -> None:
        """Contêiner sem Manager, sem contas de dispositivo e com ``/srv/ts`` recém-preparado
        (só a chave de host é preservada)."""
        self.sh("tsm-box reset")


@pytest.fixture(scope="session")
def mgr_container(manager_image) -> Iterator[MgrContainer]:
    suffix = uuid.uuid4().hex[:8]
    name, volume = f"tsm-mgr-{suffix}", f"tsm-mgr-srv-{suffix}"
    relays = [pc_relay_port(n) for n in range(1, PC_RELAYS + 1)]
    published = [a for p in [22, RELAY_PORT, *relays] for a in ("-p", f"127.0.0.1::{p}")]
    try:
        docker("run", "-d", "--platform", PLATFORM, "--name", name, "--hostname", "tsm-box",
               *capability_args(), *published, "-v", f"{volume}:/srv/ts", manager_image)
        docker("cp", f"{DEMO}{os.sep}.", f"{name}:/opt/demo")
        wait_until(lambda: docker("exec", name, "pgrep", "-x", "sshd",
                                  check=False).returncode == 0, 60, 0.5, "sshd")
        check_image_files(name)

        def mapped(port: int) -> int:
            out = docker("port", name, f"{port}/tcp").stdout.strip().splitlines()[0]
            return int(out.rsplit(":", 1)[1])

        c = MgrContainer(name, volume, mapped(22), host_keys_of(name),
                         api_port=mapped(RELAY_PORT),
                         pc_ports={n: mapped(pc_relay_port(n))
                                   for n in range(1, PC_RELAYS + 1)})
        # relays de teste: host 127.0.0.1:<mapeada> → contêiner → 127.0.0.1:8740 (o serve
        # escuta só no loopback); os de PC saem de um endereço próprio (rate limit por PC)
        docker("exec", "-d", name, "socat", f"TCP-LISTEN:{RELAY_PORT},fork,reuseaddr",
               f"TCP:127.0.0.1:{API_PORT}")
        for n in range(1, PC_RELAYS + 1):
            docker("exec", "-d", name, "socat", f"TCP-LISTEN:{pc_relay_port(n)},fork,reuseaddr",
                   f"TCP:127.0.0.1:{API_PORT},bind={pc_relay_source(n)}")
        yield c
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", volume, check=False)
