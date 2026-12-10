"""Instalação do servidor no host (``deploy/server/tsm-host``) com um host falso.

O ``FakeHost`` simula o sistema de arquivos, os pacotes do ``dpkg``, o ``apt``, o
``docker`` e o ``systemctl``, e registra cada alteração. Assim, o levantamento só de
leitura, a instalação do Docker, a do servidor, o build da imagem, a troca do endereço SSH e do projeto,
o zeramento do estado e a desinstalação são verificados sem root, sem Docker e sem a VM.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import posixpath
import sys
import tarfile
from dataclasses import dataclass, field

import pytest
from tsm_common.rules import ProjectRules, RulesError

from tests.conftest import REPO_ROOT

HOST_TOOL_PATH = REPO_ROOT / "deploy" / "server" / "tsm-host"


def _load():
    loader = importlib.machinery.SourceFileLoader("tsm_host", str(HOST_TOOL_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


T = _load()

DEPLOY = REPO_ROOT / "deploy" / "server"
AGENT = b"agente de teste"
PIN = hashlib.sha256(AGENT).hexdigest()
COMMIT = "0123456789abcdef0123456789abcdef01234567"
DEFAULT_ORIGINS = ('Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}";\n'
                   'Unattended-Upgrade::Allowed-Origins:: '
                   '"${distro_id}:${distro_codename}-security";\n'
                   'APT::Periodic::Unattended-Upgrade "1";\n')


def parsed(data: bytes) -> dict:
    """Config gerada = modelo de produção com só ``ssh.host``, ``ssh.port`` e ``projects``
    trocados (o modelo é conferido contra a imagem em ``test_server_deploy_files``)."""
    cfg = json.loads(data)
    model = json.loads((DEPLOY / "manager.json").read_text("utf-8"))
    model["ssh"].update(host=cfg["ssh"]["host"], port=cfg["ssh"]["port"])
    model["projects"] = cfg["projects"]
    assert cfg == model
    return cfg


def armored(body: bytes, *, new_format: bool = False) -> bytes:
    if new_format:
        packet = bytes([0xC0 | 6, len(body)]) + body
    else:
        packet = bytes([0x99]) + len(body).to_bytes(2, "big") + body
    b64 = base64.b64encode(packet).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: teste\n\n" + "\n".join(lines)
            + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n").encode()


KEY_BODY = b"\x04\x5e\x00\x00\x00\x01" + b"material da chave" * 10
KEY = armored(KEY_BODY)
KEY_FPR = hashlib.sha1(b"\x99" + len(KEY_BODY).to_bytes(2, "big") + KEY_BODY).hexdigest().upper()


@pytest.fixture(autouse=True)
def _docker_key(monkeypatch):
    monkeypatch.setattr(T, "DOCKER_KEY_FINGERPRINT", KEY_FPR)


@dataclass
class Node:
    kind: str
    data: bytes = b""
    uid: int = 0
    gid: int = 0
    mode: int = 0o644


@dataclass
class FakeHost:
    machine_name: str = "aarch64"
    uid: int = 0
    fs: dict = field(default_factory=dict)
    lines: list = field(default_factory=list)
    changes: list = field(default_factory=list)
    reads: list = field(default_factory=list)
    packages: dict = field(default_factory=dict)
    held: set = field(default_factory=set)
    images: dict = field(default_factory=dict)  # tag -> revisão
    codes: dict = field(default_factory=dict)   # prefixo do argv -> código
    stderr: dict = field(default_factory=dict)  # prefixo do argv -> stderr com código 0
    outputs: dict = field(default_factory=dict)  # prefixo do argv -> stdout com código 0
    forward: dict = field(default_factory=lambda: {"iptables": "ACCEPT",
                                                   "ip6tables": "ACCEPT"})
    downloads: int = 0
    clock: str = "20261207T120000Z"
    one_fs: bool = True
    dry_run = False

    def __post_init__(self) -> None:
        for d in ("/etc", "/etc/apt", "/etc/apt/sources.list.d", "/etc/apt/keyrings",
                  "/etc/ssh", "/etc/systemd", "/etc/systemd/system", "/etc/default", "/usr",
                  "/usr/bin", "/usr/local", "/usr/local/sbin", "/srv", "/var", "/var/lib",
                  "/var/tmp", "/proc", "/proc/sys", "/proc/sys/net", "/proc/sys/net/ipv4",
                  "/sys", "/sys/class", "/sys/class/net"):
            self.fs[d] = Node("dir", mode=0o755)
        self.file("/etc/os-release", b'PRETTY_NAME="Ubuntu 24.04.5 LTS"\nVERSION_CODENAME=noble\n')
        self.file("/etc/passwd", b"root:x:0:0::/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu"
                                 b":/bin/bash\n")
        self.file("/etc/group", b"root:x:0:\nubuntu:x:1000:\n")
        self.file("/etc/apt/sources.list.d/ubuntu.sources",
                  b"Types: deb\nURIs: http://ports.ubuntu.com/ubuntu-ports/\nSuites: noble\n")
        self.file("/etc/ssh/sshd_config", b"Port 22\n")
        self.file(T.IP_FORWARD, b"0\n")
        self.file("/usr/bin/python3", b"")

    # ------------------------------------------------------------ montagem

    def file(self, path: str, data: bytes, *, uid=0, gid=0, mode=0o644) -> None:
        self.fs[path] = Node("file", data, uid, gid, mode)

    def docker_installed(self) -> None:
        self.packages.update(T.DOCKER_PACKAGES)
        self.held |= set(T.DOCKER_PACKAGES)
        self.file("/usr/bin/docker", b"")

    def unchanged(self) -> bool:
        return not self.changes

    # ------------------------------------------------------------ interface do Host

    def say(self, line: str) -> None:
        self.lines.append(line)

    def euid(self) -> int:
        return self.uid

    def machine(self) -> str:
        return self.machine_name

    def read(self, path):
        node = self.fs.get(path)
        return node.data if node and node.kind == "file" else None

    def lstat(self, path):
        node = self.fs.get(path)
        return None if node is None else T.Stat(node.kind, node.uid, node.gid, node.mode)

    def listdir(self, path):
        if self.fs.get(path, Node("x")).kind != "dir":
            return None
        return sorted(p.rsplit("/", 1)[1] for p in self.fs
                      if posixpath.dirname(p) == path and p != path)

    def which(self, name):
        return f"/usr/bin/{name}" if f"/usr/bin/{name}" in self.fs else None

    def run(self, argv, *, input=None, env=None):
        self.reads.append(list(argv))
        return self.respond(list(argv))

    def change(self, argv, *, input=None, env=None, stream=False):
        self.changes.append(list(argv))
        return self.respond(list(argv))

    def _parent_ok(self, path: str) -> None:
        assert self.fs.get(posixpath.dirname(path), Node("x")).kind == "dir", path

    def write(self, path, data, *, mode, uid=0, gid=0):
        self._parent_ok(path)
        self.changes.append(["write", path])
        self.fs[path] = Node("file", data, uid, gid, mode)

    def mkdir(self, path, *, mode, uid=0, gid=0):
        self._parent_ok(path)
        assert path not in self.fs, path
        self.changes.append(["mkdir", path])
        self.fs[path] = Node("dir", b"", uid, gid, mode)

    def remove(self, path):
        self.changes.append(["remove", path])
        if self.fs.get(path, Node("x")).kind == "file":
            del self.fs[path]

    def rmdir(self, path):
        self.changes.append(["rmdir", path])
        if self.fs.get(path, Node("x")).kind == "dir" and not self.listdir(path):
            del self.fs[path]

    def rmtree(self, path):
        self.changes.append(["rmtree", path])
        for p in [p for p in self.fs if p == path or p.startswith(path + "/")]:
            del self.fs[p]

    def mkdtemp(self, prefix, parent):
        path = f"{parent}/{prefix}1"
        self.mkdir(path, mode=0o700)
        return path

    def extract(self, archive, dest):
        self.changes.append(["extract", archive, dest])
        self.fs[dest] = Node("dir", mode=0o755)
        self.fs[f"{dest}/agent"] = Node("dir", mode=0o755)

    def now(self):
        return self.clock

    def same_fs(self, a, b):
        return self.one_fs

    def move(self, src, dst):
        self._parent_ok(dst)
        assert dst not in self.fs and src in self.fs, (src, dst)
        self.changes.append(["move", src, dst])
        for p in [p for p in self.fs if p == src or p.startswith(src + "/")]:
            self.fs[dst + p[len(src):]] = self.fs.pop(p)

    def download(self, url):
        assert url == T.DOCKER_KEY_URL
        self.downloads += 1
        return KEY

    # ------------------------------------------------------------ comandos

    def respond(self, argv):
        for prefix, code in self.codes.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return T.Result(code, "", "erro simulado")
        for prefix, err in self.stderr.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return T.Result(0, "", err)
        for prefix, out in self.outputs.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return T.Result(0, out)
        tool = argv[0]
        if tool == "dpkg-query":
            names = argv[4:] if len(argv) > 4 else sorted(self.packages)
            with_version = "${Version}" in argv[3]
            def abbrev(n: str) -> str:  # retido com apt-mark hold: "hi"
                return "hi " if n in self.held else "ii "

            out = "".join(
                (f"{n}\t{self.packages[n]}\t{abbrev(n)}\n" if with_version
                 else f"{n}\t{abbrev(n)}\n")
                for n in names if n in self.packages)
            return T.Result(0 if all(n in self.packages for n in names) else 1, out)
        if tool == "dpkg":
            return T.Result(0, "arm64\n" if self.machine_name == "aarch64" else "amd64\n")
        if tool == "apt-config":
            return T.Result(0, DEFAULT_ORIGINS)
        if tool == "apt-mark":
            if argv[1] == "showhold":
                return T.Result(0, "".join(f"{p}\n" for p in sorted(self.held)))
            if argv[1] == "hold":
                self.held |= set(argv[2:])
            if argv[1] == "unhold":
                self.held -= set(argv[2:])
            return T.Result(0)
        if tool == "apt-get":
            if argv[1] == "install":
                for spec in argv[4:]:
                    name, _, version = spec.partition("=")
                    self.packages[name] = version
                self.packages.update({"pigz": "2.8-1", "iptables": "1.8.10"})
                self.file("/usr/bin/docker", b"")
                self.fs["/var/lib/docker"] = Node("dir", mode=0o710)
                self.fs["/sys/class/net/docker0"] = Node("dir")
                self.file(T.IP_FORWARD, b"1\n")
                self.forward["iptables"] = "DROP"  # o Docker ao ligar o ip_forward
                self.file("/etc/group", self.read("/etc/group") + b"docker:x:988:\n")
            if argv[1] == "purge":
                for name in argv[3:]:
                    self.packages.pop(name, None)
                self.fs.pop("/usr/bin/docker", None)
            return T.Result(0)
        if tool == T.DOCKER:
            return self.docker(argv[1:])
        if tool == T.PYTHON:
            if "-c" in argv:
                return T.Result(0, PIN + "\n")
            out = argv[argv.index("--agent-out") + 1]
            self.file(out, AGENT)
            return T.Result(0)
        if tool in ("iptables", "ip6tables") and argv[1:3] == ["-P", "FORWARD"]:
            self.forward[tool] = argv[3]
            return T.Result(0)
        if tool in ("iptables", "ip6tables") and argv[3:5] == ["-S", "FORWARD"]:
            return T.Result(0, f"-P FORWARD {self.forward[tool]}\n-A FORWARD -j DOCKER-USER\n")
        if tool in ("iptables", "ip6tables") and argv[3:4] == ["-S"]:
            if argv[2] == "nat":
                return T.Result(0, "-P PREROUTING ACCEPT\n-N DOCKER\n"
                                   "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n"
                                   "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j "
                                   "MASQUERADE\n"
                                   "-A POSTROUTING -s 10.0.0.0/8 -j MASQUERADE\n"
                                   "-A DOCKER -i docker0 -j RETURN\n")
            return T.Result(0, f"-P FORWARD {self.forward[tool]}\n-N DOCKER\n-N DOCKER-USER\n"
                               "-A FORWARD -j DOCKER-USER\n-A INPUT -j REJECT\n")
        return T.Result(0)

    def docker(self, args):
        if args[:1] == ["version"]:
            v = T.engine_version(self.packages.get("docker-ce", "0"))
            return T.Result(0, f"{v} {v}\n")
        if args[:1] == ["info"]:
            return T.Result(0, json.dumps({"LiveRestoreEnabled": True, "LoggingDriver": "local",
                                           "CgroupVersion": "2", "Driver": "overlayfs"}))
        if args[:1] == ["build"]:
            tag = args[args.index("-t") + 1]
            revision = next(a.split("=", 1)[1] for a in args if a.startswith("REVISION="))
            self.images[tag] = revision
            return T.Result(0)
        if args[:2] == ["image", "inspect"]:
            tag = args[-1]
            if tag not in self.images:
                return T.Result(1, "", "No such image")
            return T.Result(0, self.images[tag] + "\n")
        if args[:2] == ["image", "ls"]:
            return T.Result(0, "".join(f"{t}\n" for t in sorted(self.images)))
        if args[:2] == ["image", "rm"]:
            self.images.pop(args[2], None)
        return T.Result(0)


def run(host, *argv, dry_run_inner: bool = False) -> int:
    return T.main(list(argv), host=host)


def output(host) -> str:
    return "\n".join(host.lines)


def env_of(host) -> dict:
    return T.read_env(host)


# ---------------------------------------------------------------- utilidades


def test_engine_version_and_fingerprint_parsing():
    assert T.engine_version("5:29.10.1-1~ubuntu.24.04~noble") == "29.10.1"
    assert T.engine_version("2.4.2-4~ubuntu.24.04~noble") == "2.4.2"
    assert T.armored_fingerprint(KEY) == KEY_FPR
    assert T.armored_fingerprint(armored(KEY_BODY, new_format=True)) == KEY_FPR
    with pytest.raises(T.Refused, match="BEGIN PGP"):
        T.armored_fingerprint(b"lixo")
    with pytest.raises(T.Refused, match="pacote 2"):
        packet = bytes([0x88]) + bytes([3]) + b"\x04ab"
        T.armored_fingerprint(("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
                               + base64.b64encode(packet).decode()
                               + "\n-----END PGP PUBLIC KEY BLOCK-----\n").encode())
    with pytest.raises(T.Refused, match="v4"):
        T.armored_fingerprint(armored(b"\x03" + KEY_BODY[1:]))


def test_capability_args_follow_the_single_source():
    text = (DEPLOY / "capabilities").read_text("utf-8")
    args = T.capability_args(text).split()
    assert args[0::2] == ["--cap-add"] * 7
    assert args[1::2] == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID",
                          "SYS_CHROOT"]
    with pytest.raises(T.Refused):
        T.capability_args("# só comentário\n")
    with pytest.raises(T.Refused):
        T.capability_args("cap_chown\n")


def test_generated_config_is_a_valid_manager_config():
    data = T.manager_config((DEPLOY / "manager.json").read_bytes(), "127.0.0.1", 2222,
                            ["vm-check"])
    cfg = parsed(data)
    assert cfg["ssh"]["host"] == "127.0.0.1" and cfg["ssh"]["port"] == 2222
    assert cfg["projects"] == [{"id": "vm-check"}]
    assert data.endswith(b"\n")


# ---------------------------------------------------------------- check


def test_check_only_reads(monkeypatch):
    host = FakeHost()
    assert run(host, "check") == 0
    assert host.unchanged()
    text = output(host)
    for section in ("sistema", "disco", "docker", "atualizações automáticas", "portas",
                    "firewall", "ids", "instalação tsm-poc", "sshd do host", "journald", "systemd",
                    "tsm", "saída para a internet"):
        assert f"== {section}" in text
    assert "codinome: noble" in text and "ip_forward: 0" in text
    assert "http://ports.ubuntu.com/ubuntu-ports/" in text
    tools = {argv[0] for argv in host.reads}
    assert tools <= {"uname", "systemctl", "ssh", "nproc", "timedatectl", "findmnt", "df",
                     "dpkg-query", "apt-mark", "apt-config", "ss", "iptables", "ip6tables",
                     "systemd-analyze", "journalctl", "curl", T.DOCKER}, tools
    assert all(a[1] in ("--version", "is-enabled", "is-active", "list-unit-files", "--failed")
               for a in host.reads if a[0] == "systemctl")
    assert all(a[1] == "showhold" for a in host.reads if a[0] == "apt-mark")


def test_check_reports_ids_and_leftovers():
    host = FakeHost()
    host.file("/etc/passwd", host.read("/etc/passwd") + b"tsm-poc-dev-a:x:1001:1001::/:/bin/sh\n"
                                                       b"outro:x:20005:20005::/:/bin/sh\n")
    host.file("/etc/ssh/sshd_config", b"# >>> tsm-poc\n")
    assert run(host, "check") == 0
    text = output(host)
    assert "passwd: tsm-poc-dev-a:1001 outro:20005" in text
    assert "contas tsm-poc: tsm-poc-dev-a" in text
    assert "marcadores no sshd_config: presentes" in text


def test_check_reports_how_the_firewall_reload_restores():
    host = FakeHost()
    assert run(host, "check") == 0
    assert "reload sem flush: ausente" in output(host)
    host = FakeHost()
    host.file(T.NETFILTER_DEFAULTS, b"FLUSH_ON_STOP=0\n# IPTABLES_RESTORE_NOFLUSH=yes\n")
    assert run(host, "check") == 0
    assert ("reload sem flush: IPTABLES_RESTORE_NOFLUSH=(não definido) "
            "IP6TABLES_RESTORE_NOFLUSH=(não definido)") in output(host)
    host = FakeHost()
    # como na imagem da Oracle: comentado no modelo e ligado no fim do arquivo
    host.file(T.NETFILTER_DEFAULTS, b"# IPTABLES_RESTORE_NOFLUSH=yes\n"
                                    b"IPTABLES_RESTORE_NOFLUSH=no\n"
                                    b"IPTABLES_RESTORE_NOFLUSH=yes\n"
                                    b"IP6TABLES_RESTORE_NOFLUSH=\"yes\"\n")
    assert run(host, "check") == 0
    assert host.unchanged()
    assert ("reload sem flush: IPTABLES_RESTORE_NOFLUSH=yes "
            "IP6TABLES_RESTORE_NOFLUSH=yes") in output(host)


def test_check_reports_a_pending_reboot_and_the_next_kernel():
    host = FakeHost()
    assert run(host, "check") == 0
    assert "kernel do próximo boot: nenhum vmlinuz-* em /boot" in output(host)
    assert "reinício pendente: não" in output(host)
    host = FakeHost()
    host.fs["/boot"] = Node("dir", mode=0o755)
    host.fs["/run"] = Node("dir", mode=0o755)
    host.file(T.KERNEL_RELEASE, b"7.0.0-1013-oracle\n")
    for release in ("7.0.0-1013-oracle", "7.0.0-1017-oracle", "7.0.0-999-oracle"):
        host.file(f"/boot/vmlinuz-{release}", b"")
    host.file("/boot/vmlinuz.old", b"")
    host.file(T.REBOOT_REQUIRED, b"*** System restart required ***\n")
    host.file(T.REBOOT_REQUIRED + ".pkgs", b"linux-image-7.0.0-1017-oracle\nlibc6\nlibc6\n")
    assert run(host, "check") == 0
    assert host.unchanged()
    text = output(host)
    assert ("kernel do próximo boot: 7.0.0-1017-oracle (em execução: 7.0.0-1013-oracle; "
            "vale a partir do próximo boot)") in text
    assert "reinício pendente: sim (libc6 linux-image-7.0.0-1017-oracle)" in text
    host = FakeHost()
    host.fs["/boot"] = Node("dir", mode=0o755)
    host.fs["/run"] = Node("dir", mode=0o755)
    host.file(T.KERNEL_RELEASE, b"7.0.0-1017-oracle\n")
    host.file("/boot/vmlinuz-7.0.0-1017-oracle", b"")
    host.file(T.REBOOT_REQUIRED, b"")
    assert run(host, "check") == 0
    assert "kernel do próximo boot: 7.0.0-1017-oracle (o em execução)" in output(host)
    assert "reinício pendente: sim\n" in output(host) + "\n"


def test_check_requires_root():
    host = FakeHost(uid=1000)
    assert run(host, "check") == 2
    assert "root" in output(host)


def test_read_only_host_refuses_changes():
    ro = T.ReadOnlyHost(FakeHost())
    with pytest.raises(AssertionError):
        ro.change(["rm", "-rf", "/"])
    with pytest.raises(AssertionError):
        ro.write("/etc/x", b"", mode=0o644)


# ---------------------------------------------------------------- docker


def test_docker_install_in_order_and_idempotent():
    host = FakeHost()
    assert run(host, "docker") == 0, output(host)
    order = [c[0] if c[0] != "write" else c[1] for c in host.changes]
    assert order.index(T.DAEMON_JSON) < order.index("apt-get")
    install = next(c for c in host.changes if c[:2] == ["apt-get", "install"])
    assert install[2:4] == ["-y", "--no-install-recommends"]
    assert sorted(install[4:]) == sorted(f"{p}={v}" for p, v in T.DOCKER_PACKAGES.items())
    assert host.held == set(T.DOCKER_PACKAGES)
    assert host.read(T.DAEMON_JSON) == (DEPLOY / "daemon.json").read_bytes()
    assert host.read(T.KEYRING) == KEY
    sources = host.read(T.SOURCES).decode()
    assert "Architectures: arm64" in sources and f"Signed-By: {T.KEYRING}" in sources
    record = json.loads(host.read(T.RECORD))
    assert record["docker"]["ip_forward"] == "0"
    assert record["docker"]["forward_policy"] == {"iptables": "ACCEPT", "ip6tables": "ACCEPT"}
    assert record["docker"]["docker_group_existed"] is False
    assert {"pigz", "iptables", *T.DOCKER_PACKAGES} <= set(record["docker"]["packages"])
    assert "docker 29.10.1, live-restore" in output(host)

    host.changes.clear()
    assert run(host, "docker") == 0
    assert host.unchanged() and host.downloads == 1
    assert "nada a fazer" in output(host)


def test_docker_dry_run_changes_nothing():
    host = FakeHost()
    assert run(host, "docker", "--dry-run") == 0
    assert host.unchanged()
    assert "[dry-run] apt-get install -y --no-install-recommends" in output(host)
    assert f"[dry-run] gravaria {T.DAEMON_JSON}" in output(host)


@pytest.mark.parametrize("setup, expected", [
    (lambda h: h.packages.update({"docker.io": "24.0"}), "conflitantes instalados: docker.io"),
    (lambda h: h.packages.update({"docker-ce": "5:28.0.0-1~ubuntu.24.04~noble"}),
     "outra versão"),
    (lambda h: h.fs.update({"/var/lib/docker": Node("dir"),
                            "/var/lib/docker/image": Node("dir")}),
     "/var/lib/docker já tem conteúdo"),
    (lambda h: h.fs.update({"/var/lib/containerd": Node("dir"),
                            "/var/lib/containerd/x": Node("file")}),
     "/var/lib/containerd já tem conteúdo"),
    (lambda h: h.fs.update({"/etc/docker": Node("dir"),
                            T.DAEMON_JSON: Node("file", b'{"debug": true}')}),
     "daemon.json existe com outro conteúdo"),
    (lambda h: h.file(T.SOURCES, b"outra coisa"), "docker.sources existe"),
    (lambda h: h.file("/etc/apt/sources.list.d/velho.list",
                      b"deb https://download.docker.com/linux/ubuntu noble stable"),
     "outra fonte apt do Docker"),
    (lambda h: h.file(T.KEYRING, armored(b"\x04outra chave qualquer")), "fingerprint"),
    (lambda h: h.file("/etc/os-release", b"VERSION_CODENAME=jammy\n"), "noble"),
])
def test_docker_refusals_change_nothing(setup, expected):
    host = FakeHost()
    setup(host)
    assert run(host, "docker") == 3, output(host)
    assert expected in output(host)
    assert host.unchanged()


def test_docker_refuses_when_unattended_upgrades_would_update_it(monkeypatch):
    host = FakeHost()
    monkeypatch.setattr(sys.modules[__name__], "DEFAULT_ORIGINS", DEFAULT_ORIGINS
                        + 'Unattended-Upgrade::Origins-Pattern:: "origin=Docker";\n')
    assert run(host, "docker") == 3
    assert "unattended-upgrades" in output(host) and host.unchanged()


def test_docker_architecture_and_root():
    assert run(FakeHost(machine_name="x86_64"), "docker") == 3
    host = FakeHost(machine_name="x86_64")
    assert run(host, "docker", "--allow-arch") == 0
    assert "Architectures: amd64" in host.read(T.SOURCES).decode()
    assert run(FakeHost(uid=1000), "docker") == 2
    assert run(FakeHost(machine_name="riscv64"), "docker", "--allow-arch") == 3


def test_docker_failures():
    host = FakeHost()
    host.codes[("apt-get", "install")] = 100
    assert run(host, "docker") == 1
    assert "apt-get install" in output(host)
    # o registro já existe: o uninstall docker desfaz as gravações feitas
    assert T.DOCKER_PACKAGES.keys().isdisjoint(json.loads(host.read(T.RECORD))["docker"]
                                               ["packages"])
    host = FakeHost()
    host.codes[(T.DOCKER, "version")] = 1
    assert run(host, "docker") == 1 and "docker version" in output(host)


def test_docker_uninstall_undoes_the_install():
    host = FakeHost()
    before = {p: n.data for p, n in host.fs.items()}
    assert run(host, "docker") == 0
    host.changes.clear()
    assert run(host, "uninstall", "docker") == 0, output(host)
    purge = next(c for c in host.changes if c[:2] == ["apt-get", "purge"])
    assert {"pigz", "iptables", *T.DOCKER_PACKAGES} <= set(purge[3:])
    assert ["groupdel", "docker"] in host.changes
    assert ["iptables", "-t", "filter", "-D", "FORWARD", "-j", "DOCKER-USER"] in host.changes
    assert ["iptables", "-t", "nat", "-D", "PREROUTING", "-m", "addrtype", "--dst-type",
            "LOCAL", "-j", "DOCKER"] in host.changes
    assert ["iptables", "-t", "filter", "-X", "DOCKER-USER"] in host.changes
    assert ["iptables", "-t", "nat", "-D", "POSTROUTING", "-s", "172.17.0.0/16", "!", "-o",
            "docker0", "-j", "MASQUERADE"] in host.changes
    assert not any("10.0.0.0/8" in c for c in host.changes)  # regra alheia ao Docker fica
    assert ["iptables", "-t", "filter", "-D", "INPUT", "-j", "REJECT"] not in host.changes
    assert ["ip", "link", "delete", "docker0"] in host.changes
    assert ["sysctl", "-w", "net.ipv4.ip_forward=0"] in host.changes
    restore = ["iptables", "-P", "FORWARD", "ACCEPT"]
    assert host.changes.index(restore) > host.changes.index(
        ["sysctl", "-w", "net.ipv4.ip_forward=0"])
    assert not any(c[:2] == ["ip6tables", "-P"] for c in host.changes)  # já estava igual
    assert host.forward == {"iptables": "ACCEPT", "ip6tables": "ACCEPT"}
    for path in (T.KEYRING, T.SOURCES, T.DAEMON_JSON, "/var/lib/docker", "/etc/docker",
                 T.RECORD, T.RECORD_DIR):
        assert path not in host.fs, path
    assert set(before) - set(host.fs) == set()
    assert run(host, "uninstall", "docker") == 0 and "nada a fazer" in output(host)


def test_docker_uninstall_keeps_and_reports_an_unrecorded_forward_policy():
    host = FakeHost()
    assert run(host, "docker") == 0
    record = json.loads(host.read(T.RECORD))
    del record["docker"]["forward_policy"]  # registro gravado antes da anotação
    host.file(T.RECORD, json.dumps(record).encode(), mode=0o600)
    host.changes.clear()
    assert run(host, "uninstall", "docker") == 0, output(host)
    assert not any(c[1:3] == ["-P", "FORWARD"] for c in host.changes if len(c) > 2)
    assert host.forward["iptables"] == "DROP"
    assert ("política do FORWARD não anotada na instalação; atual: ip6tables ACCEPT, "
            "iptables DROP") in output(host)
    assert "iptables -P FORWARD <política>" in output(host)


def test_docker_dry_run_records_nothing_about_the_forward_policy():
    host = FakeHost()
    assert run(host, "docker", "--dry-run") == 0
    assert host.unchanged() and host.forward["iptables"] == "ACCEPT"


def test_docker_uninstall_refused_while_the_server_is_installed():
    host = FakeHost()
    host.docker_installed()
    host.file(T.RECORD, json.dumps({"format": 1, "host": {"files": [T.ENV_FILE], "dirs": []},
                                    "docker": {"files": [], "dirs": [], "packages": [],
                                               "ip_forward": "0",
                                               "docker_group_existed": False}}).encode())
    host.fs[T.RECORD_DIR] = Node("dir", mode=0o700)
    assert run(host, "uninstall", "docker") == 3 and host.unchanged()
    assert run(host, "uninstall", "docker", "--remove-state") == 2


# ---------------------------------------------------------------- install


INSTALL = ("install", "--ssh-host", "127.0.0.1", "--project", "vm-check")


def installed_host(**kw) -> FakeHost:
    host = FakeHost(**kw)
    host.docker_installed()
    return host


def test_install_layout_units_and_env():
    host = installed_host()
    assert run(host, *INSTALL) == 0, output(host)
    st = host.lstat(T.STATE)
    assert (st.kind, st.uid, st.gid, st.mode) == ("dir", 0, 0, 0o755)
    st = host.lstat(T.STATE_ETC)
    assert (st.uid, st.gid, st.mode) == (0, 0, 0o755)
    node = host.fs[T.CONFIG]
    assert (node.uid, node.gid, node.mode) == (0, 19000, 0o640)
    assert parsed(node.data)["ssh"]["host"] == "127.0.0.1"
    for unit in T.UNITS:
        assert host.read(f"{T.UNIT_DIR}/{unit}") == (DEPLOY / unit).read_bytes()
    assert host.fs[T.CLI_PATH].mode == 0o755
    env = env_of(host)
    assert env["TSM_BIND"] == "127.0.0.1" and env["TSM_IMAGE"] == ""
    assert env["TSM_CAP_ARGS"].count("--cap-add") == 7
    verify = next(c for c in host.changes if c[0] == "systemd-analyze")
    assert verify == ["systemd-analyze", "verify",
                      *[f"{T.UNIT_DIR}/{u}" for u in T.UNITS]]
    assert ["systemctl", "enable", "tsm-server.service"] in host.changes
    assert not any(T.TIMER in c for c in host.changes if c[0] == "systemctl")
    assert "próximo: tsm-host image" in output(host)
    record = json.loads(host.read(T.RECORD))["host"]
    assert record["dirs"] == [T.STATE]
    assert T.ENV_FILE in record["files"] and T.CLI_PATH in record["files"]

    host.changes.clear()
    assert run(host, *INSTALL) == 0
    assert not [c for c in host.changes if c[0] in ("write", "mkdir")
                and c[1] != T.RECORD]
    host.changes.clear()
    assert run(host, *INSTALL, "--enable-backup", "--bind", "0.0.0.0") == 0
    assert ["systemctl", "enable", "--now", T.TIMER] in host.changes
    assert env_of(host)["TSM_BIND"] == "0.0.0.0"


def test_install_keeps_the_images_of_the_env_file():
    host = installed_host()
    host.file(T.ENV_FILE, T.render_env("tsm-server:a", "tsm-server:b", "127.0.0.1", "x"))
    assert run(host, *INSTALL) == 0
    env = env_of(host)
    assert (env["TSM_IMAGE"], env["TSM_PREVIOUS_IMAGE"]) == ("tsm-server:a", "tsm-server:b")
    assert env["TSM_CAP_ARGS"].startswith("--cap-add CHOWN")


def test_install_dry_run_changes_nothing():
    host = installed_host()
    assert run(host, *INSTALL, "--dry-run") == 0
    assert host.unchanged()
    assert f"[dry-run] criaria {T.STATE}/" in output(host)


@pytest.mark.parametrize("setup, expected", [
    (lambda h: h.packages.clear(), "Docker fixado ausente"),
    (lambda h: h.file("/etc/passwd", h.read("/etc/passwd") + b"x:x:19000:0::/:/bin/sh\n"),
     "usuário x:19000"),
    (lambda h: h.file("/etc/group", h.read("/etc/group") + b"g:x:25000:\n"), "grupo g:25000"),
    (lambda h: h.fs.update({T.STATE: Node("dir", uid=1000, mode=0o755)}),
     "esperado diretório de root"),
    (lambda h: h.fs.update({T.STATE: Node("dir", mode=0o777)}), "escrita para grupo"),
    (lambda h: h.fs.update({T.STATE: Node("link")}), "encontrado link"),
    (lambda h: h.fs.update({T.STATE: Node("dir", mode=0o755),
                            T.STATE_ETC: Node("dir", mode=0o750)}), "root:root 0755"),
    (lambda h: h.fs.update({T.STATE: Node("dir", mode=0o755),
                            T.STATE_ETC: Node("dir", mode=0o755),
                            T.CONFIG: Node("file", b"{}", 0, 19000, 0o640)}),
     "manager.json existe com outro conteúdo"),
    (lambda h: h.fs.update({T.STATE: Node("dir", mode=0o755),
                            T.STATE_ETC: Node("dir", mode=0o755),
                            T.CONFIG: Node("file", b"{}", 0, 0, 0o644)}), "0:19000 0640"),
    (lambda h: h.file(f"{T.UNIT_DIR}/tsm-server.service", b"outra"), "--replace-units"),
])
def test_install_refusals_change_nothing(setup, expected):
    host = installed_host()
    setup(host)
    assert run(host, *INSTALL) == 3, output(host)
    assert expected in output(host)
    assert host.unchanged()


@pytest.mark.parametrize("args", [
    ("install",),
    ("install", "--ssh-host", "x"),
    ("install", "--ssh-host", "x", "--project", "Ruim"),
    (*INSTALL, "--ssh-port", "0"),
    (*INSTALL, "--bind", "::1"),
    (*INSTALL, "--keep-config"),
    ("uninstall", "host", "--remove-state"),
    ("uninstall", "host", "--remove-state", "--confirm", "/srv"),
    ("nada",),
])
def test_install_usage_errors(args):
    host = installed_host()
    assert run(host, *args) == 2
    assert host.unchanged()


def test_install_keep_config_and_replace_units():
    host = installed_host()
    assert run(host, "install", "--keep-config") == 3  # sem config ainda
    assert run(host, *INSTALL) == 0
    host.file(T.CONFIG, b'{"provisioner": {"uid_range": [30000, 30009]}}\n', gid=19000,
              mode=0o640)
    host.file("/etc/passwd", host.read("/etc/passwd") + b"x:x:25000:0::/:/bin/sh\n")
    assert run(host, "install", "--keep-config") == 0, output(host)  # faixa da config
    host.file(f"{T.UNIT_DIR}/tsm-backup.timer", b"antiga")
    assert run(host, "install", "--keep-config") == 3
    assert run(host, "install", "--keep-config", "--replace-units") == 0
    assert host.read(f"{T.UNIT_DIR}/tsm-backup.timer") == (DEPLOY / "tsm-backup.timer"
                                                           ).read_bytes()


def test_install_rolls_back_when_verify_fails():
    host = installed_host()
    host.codes[("systemd-analyze", "verify")] = 1
    assert run(host, *INSTALL) == 1
    assert "systemd-analyze verify recusou" in output(host)
    for unit in T.UNITS:
        assert f"{T.UNIT_DIR}/{unit}" not in host.fs
    assert T.CLI_PATH not in host.fs
    assert not any(c[:2] == ["systemctl", "daemon-reload"] for c in host.changes)
    # com unit anterior trocada, a anterior volta
    host = installed_host()
    host.file(f"{T.UNIT_DIR}/tsm-backup.timer", b"antiga")
    host.codes[("systemd-analyze", "verify")] = 1
    assert run(host, *INSTALL, "--replace-units") == 1
    assert host.read(f"{T.UNIT_DIR}/tsm-backup.timer") == b"antiga"


VENDOR_WARNING = ("Configuration file /usr/lib/systemd/system/vendor-agent.timer is marked "
                  "executable. Please remove executable permission bits. Proceeding anyway.\n")


def test_install_ignores_verify_warnings_about_other_units():
    host = installed_host()
    host.stderr[("systemd-analyze", "verify")] = VENDOR_WARNING
    assert run(host, *INSTALL) == 0, output(host)
    assert "avisos sobre outras units do host, ignorados" in output(host)
    assert "vendor-agent.timer is marked executable" in output(host)
    assert ["systemctl", "enable", T.SERVICE] in host.changes
    assert host.read(T.CLI_PATH) is not None


def test_install_refuses_verify_warnings_about_its_own_units():
    host = installed_host()
    host.stderr[("systemd-analyze", "verify")] = (
        VENDOR_WARNING + f"{T.UNIT_DIR}/tsm-server.service:9: Unknown key name 'Foo' in "
        "section 'Service', ignoring.\n")
    assert run(host, *INSTALL) == 1
    assert "systemd-analyze verify recusou" in output(host)
    assert f"{T.UNIT_DIR}/tsm-server.service" not in host.fs and T.CLI_PATH not in host.fs
    assert not any(c[:2] == ["systemctl", "daemon-reload"] for c in host.changes)


def test_install_reports_a_failing_systemctl():
    host = installed_host()
    host.codes[("systemctl", "enable")] = 1
    assert run(host, *INSTALL) == 1 and "systemctl enable" in output(host)


def test_host_uninstall_keeps_or_removes_the_state():
    host = installed_host()
    assert run(host, *INSTALL) == 0
    host.file(T.ENV_FILE, T.render_env("tsm-server:a", "tsm-server:b", "127.0.0.1", "x"))
    host.images.update({"tsm-server:a": COMMIT, "tsm-server:b": COMMIT})
    host.changes.clear()
    assert run(host, "uninstall", "host") == 0, output(host)
    assert ["systemctl", "disable", "--now", T.TIMER] in host.changes
    assert [T.DOCKER, "image", "rm", "tsm-server:a"] in host.changes
    assert [T.DOCKER, "builder", "prune", "-f"] in host.changes
    for path in (T.ENV_FILE, T.CLI_PATH, *[f"{T.UNIT_DIR}/{u}" for u in T.UNITS]):
        assert path not in host.fs
    assert T.CONFIG in host.fs and "estado mantido" in output(host)
    assert run(host, "uninstall", "host") == 0 and "nada a fazer" in output(host)

    host = installed_host()
    assert run(host, *INSTALL) == 0
    assert run(host, "uninstall", "host", "--remove-state", "--confirm", T.STATE) == 0
    assert T.STATE not in host.fs and T.RECORD not in host.fs


def test_host_uninstall_keeps_a_state_it_did_not_create():
    host = installed_host()
    host.fs[T.STATE] = Node("dir", mode=0o755)
    assert run(host, *INSTALL) == 0
    assert run(host, "uninstall", "host", "--remove-state", "--confirm", T.STATE) == 0
    assert T.STATE in host.fs and "não foi criado por tsm-host" in output(host)


# ---------------------------------------------------------------- config


def configured_host() -> FakeHost:
    host = installed_host()
    assert run(host, *INSTALL) == 0
    host.changes.clear()
    host.lines.clear()
    return host


def test_config_changes_only_the_ssh_address():
    host = configured_host()
    assert run(host, "config", "--ssh-host", "147.15.83.232") == 0, output(host)
    assert host.read(T.CONFIG) == T.manager_config((DEPLOY / "manager.json").read_bytes(),
                                                    "147.15.83.232", 2222, ["vm-check"])
    node = host.fs[T.CONFIG]
    assert (node.uid, node.gid, node.mode) == (0, 19000, 0o640)
    assert json.loads(host.read(T.RECORD))["host"]["ssh_previous"] == {"host": "127.0.0.1",
                                                                       "port": 2222}
    text = output(host)
    assert "ssh.host: 127.0.0.1 → 147.15.83.232" in text and "ssh.port" not in text
    assert "systemctl restart tsm-server" in text
    assert "tsm-host config --ssh-host 127.0.0.1 --ssh-port 2222" in text
    assert {c[0] for c in host.changes} == {"write"}  # nada reiniciado
    host.changes.clear()
    assert run(host, "config", "--ssh-host", "147.15.83.232") == 0
    assert host.unchanged() and "nada a fazer" in output(host)
    assert run(host, "config", "--ssh-host", "ts.example.net", "--ssh-port", "22") == 0
    cfg = parsed(host.read(T.CONFIG))
    assert (cfg["ssh"]["host"], cfg["ssh"]["port"]) == ("ts.example.net", 22)
    assert "ssh.port: 2222 → 22" in output(host)
    assert json.loads(host.read(T.RECORD))["host"]["ssh_previous"] == {
        "host": "147.15.83.232", "port": 2222}


def test_config_dry_run_changes_nothing():
    host = configured_host()
    assert run(host, "config", "--ssh-host", "147.15.83.232", "--dry-run") == 0
    assert host.unchanged()
    assert f"[dry-run] gravaria {T.CONFIG}" in output(host)
    assert "ssh.host: 127.0.0.1 → 147.15.83.232" in output(host)


@pytest.mark.parametrize("setup, expected", [
    (lambda h: h.fs.pop(T.CONFIG), "manager.json ausente"),
    (lambda h: setattr(h.fs[T.CONFIG], "mode", 0o644), "0:19000 0640"),
    (lambda h: setattr(h.fs[T.CONFIG], "gid", 0), "0:19000 0640"),
    (lambda h: setattr(h.fs[T.CONFIG], "data", b"{"), "JSON inválido"),
    (lambda h: setattr(h.fs[T.CONFIG], "data", b'{"ssh": 1}'), "sem ssh.host"),
    (lambda h: h.fs.pop(T.RECORD), "nenhum servidor instalado"),
])
def test_config_refusals_change_nothing(setup, expected):
    host = configured_host()
    setup(host)
    assert run(host, "config", "--ssh-host", "147.15.83.232") == 3, output(host)
    assert expected in output(host)
    assert host.unchanged()


@pytest.mark.parametrize("args", [
    ("config",),
    ("config", "--ssh-host", "tem espaço"),
    ("config", "--ssh-host", "-x.example.net"),
    ("config", "--ssh-host", "x" * 254),
    ("config", "--ssh-host", "h", "--ssh-port", "0"),
    ("config", "--ssh-host", "h", "--ssh-port", "65536"),
])
def test_config_usage_errors(args):
    host = configured_host()
    assert run(host, *args) == 2
    assert host.unchanged()
    assert run(FakeHost(uid=1000), "config", "--ssh-host", "h") == 2


# ---------------------------------------------------------------- reset-state


RESET = ("reset-state", "--confirm", "/srv/tsm")


def state_host() -> FakeHost:
    """Servidor instalado e já usado: banco, projeto, TLS, chave de host e backups."""
    host = configured_host()
    for name, uid, mode in (("manager", 19000, 0o700), ("projects", 19000, 0o755),
                            ("tls", 0, 0o755), ("ssh", 0, 0o755), ("backups", 0, 0o700)):
        host.fs[f"{T.STATE}/{name}"] = Node("dir", uid=uid, gid=uid, mode=mode)
    host.file(f"{T.STATE}/manager/tsm.db", b"banco", uid=19000, gid=19000, mode=0o600)
    host.fs[f"{T.STATE}/projects/vm-check"] = Node("dir", uid=19000, gid=19000, mode=0o755)
    host.file(f"{T.STATE}/tls/server.crt", b"cert")
    host.file(f"{T.STATE}/ssh/ssh_host_ed25519_key", b"chave", mode=0o600)
    host.file(f"{T.STATE}/backups/tsm-backup-1.tar", b"tar", mode=0o600)
    host.changes.clear()
    return host


def test_reset_state_moves_only_the_test_state():
    host = state_host()
    config = host.read(T.CONFIG)
    assert run(host, *RESET) == 0, output(host)
    target = f"{T.RECORD_DIR}/reset-{host.clock}"
    st = host.lstat(target)
    assert (st.kind, st.uid, st.gid, st.mode) == ("dir", 0, 0, 0o700)
    assert host.read(f"{target}/manager/tsm.db") == b"banco"
    assert host.fs[f"{target}/manager"].uid == 19000  # dono e modo mantidos
    assert f"{target}/projects/vm-check" in host.fs
    for gone in ("manager", "projects"):
        assert f"{T.STATE}/{gone}" not in host.fs
    assert host.read(T.CONFIG) == config
    for kept in ("tls/server.crt", "ssh/ssh_host_ed25519_key", "backups/tsm-backup-1.tar"):
        assert host.read(f"{T.STATE}/{kept}") is not None, kept
    assert json.loads(host.read(T.RECORD))["host"]["resets"] == [target]
    assert ["systemctl", "is-active", T.SERVICE] in host.reads
    assert [c[0] for c in host.changes] == ["mkdir", "move", "move", "write"]
    text = output(host)
    assert "init-project" in text and f"--from {target}" in text
    host.changes.clear()
    assert run(host, *RESET) == 0
    assert host.unchanged() and "nada a fazer" in output(host)


def test_reset_state_from_brings_the_previous_state_back():
    host = state_host()
    assert run(host, *RESET) == 0
    first = f"{T.RECORD_DIR}/reset-{host.clock}"
    host.fs[f"{T.STATE}/manager"] = Node("dir", uid=19000, gid=19000, mode=0o700)
    host.file(f"{T.STATE}/manager/tsm.db", b"banco novo", uid=19000, gid=19000, mode=0o600)
    host.clock = "20261207T130000Z"
    assert run(host, *RESET, "--from", first) == 0, output(host)
    second = f"{T.RECORD_DIR}/reset-20261207T130000Z"
    assert host.read(f"{T.STATE}/manager/tsm.db") == b"banco"
    assert f"{T.STATE}/projects/vm-check" in host.fs
    assert host.read(f"{second}/manager/tsm.db") == b"banco novo"
    assert first not in host.fs
    assert json.loads(host.read(T.RECORD))["host"]["resets"] == [second]
    assert f"devolvido a {T.STATE}" in output(host)
    # sem nada no lugar, só devolve
    host.clock = "20261207T140000Z"
    assert run(host, *RESET) == 0
    third = f"{T.RECORD_DIR}/reset-20261207T140000Z"
    assert run(host, *RESET, "--from", third) == 0
    assert host.read(f"{T.STATE}/manager/tsm.db") == b"banco"
    assert json.loads(host.read(T.RECORD))["host"]["resets"] == [second]


def test_reset_state_dry_run_changes_nothing():
    host = state_host()
    assert run(host, *RESET, "--dry-run") == 0
    assert host.unchanged()
    assert f"[dry-run] moveria {T.STATE}/manager para {T.RECORD_DIR}/reset-" in output(host)


@pytest.mark.parametrize("setup, args, expected", [
    (lambda h: h.outputs.update({("systemctl", "is-active"): "active\n"}), (), "ativo"),
    (lambda h: h.outputs.update({(T.DOCKER, "container", "inspect"): "true\n"}), (),
     "ativo"),
    (lambda h: h.fs.update({f"{T.STATE}/.tsm-restore-1": Node("dir", mode=0o700)}), (),
     "restauração interrompida"),
    (lambda h: h.fs.update({f"{T.STATE}/projects": Node("link")}), (), "projects"),
    (lambda h: setattr(h, "one_fs", False), (), "mesmo sistema de arquivos"),
    (lambda h: h.fs.pop(T.RECORD), (), "nenhum servidor instalado"),
    (lambda h: h.fs.update({f"{T.RECORD_DIR}/reset-{h.clock}": Node("dir", mode=0o700)}), (),
     "já existe"),
    (lambda h: None, ("--from", f"{T.RECORD_DIR}/reset-20260101T000000Z"),
     "não é um estado movido"),
])
def test_reset_state_refusals_change_nothing(setup, args, expected):
    host = state_host()
    setup(host)
    assert run(host, *RESET, *args) == 3, output(host)
    assert expected in output(host)
    assert host.unchanged()


def test_reset_state_from_refuses_a_changed_directory():
    host = state_host()
    assert run(host, *RESET) == 0
    target = f"{T.RECORD_DIR}/reset-{host.clock}"
    host.file(f"{target}/extra", b"x")
    host.changes.clear()
    assert run(host, *RESET, "--from", target) == 3
    assert "extra" in output(host) and host.unchanged()
    del host.fs[f"{target}/extra"]
    host.fs[target].mode = 0o755
    assert run(host, *RESET, "--from", target) == 3
    assert "0700" in output(host) and host.unchanged()


@pytest.mark.parametrize("args", [("reset-state",), ("reset-state", "--confirm", "/srv")])
def test_reset_state_usage_errors(args):
    host = state_host()
    assert run(host, *args) == 2
    assert host.unchanged()


def test_host_uninstall_keeps_moved_states_unless_removing_the_state():
    host = state_host()
    assert run(host, *RESET) == 0
    target = f"{T.RECORD_DIR}/reset-{host.clock}"
    assert run(host, "uninstall", "host") == 0
    assert target in host.fs and f"estado anterior mantido em {target}" in output(host)
    host = state_host()
    assert run(host, *RESET) == 0
    assert run(host, "uninstall", "host", "--remove-state", "--confirm", T.STATE) == 0
    assert target not in host.fs and T.RECORD_DIR not in host.fs


# ---------------------------------------------------------------- config --project


SWITCH = ("config", "--project", "producao", "--allow", "data/", "--allow", "data-x/",
          "--ignore", "*.bak")


def reset_host() -> FakeHost:
    """Estado de teste já movido pelo reset-state e serviço parado."""
    host = state_host()
    assert run(host, *RESET) == 0
    host.changes.clear()
    host.lines.clear()
    return host


def test_config_switches_the_project_after_a_reset():
    host = reset_host()
    original = host.read(T.CONFIG)
    assert run(host, *SWITCH) == 0, output(host)
    cfg = parsed(host.read(T.CONFIG))
    assert cfg["projects"] == [{"id": "producao", "rules": {
        "allow": ["data/", "data-x/"], "ignore": ["*.bak"]}}]
    assert cfg["ssh"] == json.loads(original)["ssh"]
    node = host.fs[T.CONFIG]
    assert (node.uid, node.gid, node.mode) == (0, 19000, 0o640)
    rules = ProjectRules.from_dict(cfg["projects"][0]["rules"])
    assert rules.allow == ("data/", "data-x/") and rules.ignore == ("*.bak",)
    assert json.loads(host.read(T.RECORD))["host"]["projects_previous"] == [{"id": "vm-check"}]
    text = output(host)
    assert "projetos: vm-check → producao (allow: data/, data-x/; ignore: *.bak)" in text
    assert "vale na próxima subida do tsm-server; desfazer: tsm-host config --project " \
           "vm-check" in text
    assert "init-project --project producao" in text
    assert {c[0] for c in host.changes} == {"write"}
    host.changes.clear()
    assert run(host, *SWITCH) == 0
    assert host.unchanged() and "nada a fazer" in output(host)
    assert run(host, "config", "--project", "vm-check") == 0
    assert host.read(T.CONFIG) == original
    text = output(host)
    assert "desfazer: tsm-host config --project producao --allow data/ --allow data-x/ " \
           "--ignore '*.bak'" in text


def test_config_changes_the_address_and_the_project_together():
    host = reset_host()
    assert run(host, "config", "--ssh-host", "147.15.83.232", "--project", "producao") == 0
    cfg = parsed(host.read(T.CONFIG))
    assert cfg["ssh"]["host"] == "147.15.83.232" and cfg["projects"] == [{"id": "producao"}]
    assert "desfazer: tsm-host config --ssh-host 127.0.0.1 --ssh-port 2222 --project " \
           "vm-check" in output(host)


def test_config_reports_a_previous_list_it_cannot_rebuild():
    host = reset_host()
    cfg = json.loads(host.read(T.CONFIG))
    cfg["projects"] = [{"id": "a"}, {"id": "b"}]
    host.fs[T.CONFIG].data = (json.dumps(cfg, indent=2) + "\n").encode()
    assert run(host, "config", "--project", "producao") == 0
    text = output(host)
    assert "projetos: a, b → producao" in text and "desfazer" not in text
    assert f"lista anterior de projetos em {T.RECORD}" in text
    assert json.loads(host.read(T.RECORD))["host"]["projects_previous"] == cfg["projects"]


def test_config_project_dry_run_changes_nothing():
    host = reset_host()
    assert run(host, *SWITCH, "--dry-run") == 0
    assert host.unchanged()
    assert f"[dry-run] gravaria {T.CONFIG}" in output(host)


@pytest.mark.parametrize("setup, expected", [
    (lambda h: h.outputs.update({("systemctl", "is-active"): "active\n"}), "ativo"),
    (lambda h: h.outputs.update({(T.DOCKER, "container", "inspect"): "true\n"}), "ativo"),
    (lambda h: h.fs.update({
        f"{T.STATE}/projects": Node("dir", uid=19000, gid=19000, mode=0o755),
        f"{T.STATE}/projects/vm-check": Node("dir", uid=19000, gid=19000, mode=0o755)}),
     "o projeto vm-check tem estado"),
])
def test_config_project_refusals_change_nothing(setup, expected):
    host = reset_host()
    setup(host)
    assert run(host, *SWITCH) == 3, output(host)
    assert expected in output(host)
    assert host.unchanged()


def test_config_keeps_a_project_with_state_when_only_its_rules_change():
    host = state_host()
    assert run(host, "config", "--project", "vm-check", "--allow", "data/") == 0, output(host)
    assert parsed(host.read(T.CONFIG))["projects"] == [
        {"id": "vm-check", "rules": {"allow": ["data/"], "ignore": []}}]


@pytest.mark.parametrize("args", [
    ("config", "--project", "Producao"),
    ("config", "--project", "-x"),
    ("config", "--allow", "data/"),
    ("config", "--ignore", "*.bak"),
    ("config", "--ssh-port", "22"),
    ("config", "--project", "p", "--allow", "data/scripts/"),
    ("config", "--project", "p", "--ignore", "a,b"),
])
def test_config_project_usage_errors(args):
    host = reset_host()
    assert run(host, *args) == 2, output(host)
    assert host.unchanged()


@pytest.mark.parametrize("kind, value", [
    ("allow", "data/"), ("allow", "ts-project.json"), ("allow", "data/scripts/"),
    ("allow", "./"), ("allow", "../"), ("allow", "dados com espaço/"),
    ("ignore", "*.bak"), ("ignore", "!keep.lua"), ("ignore", "/build/"), ("ignore", " x"),
    ("ignore", "a,b"), ("ignore", 'a"b'), ("ignore", "a\\b"), ("ignore", "!"),
    ("ignore", "/"), ("ignore", "C:/x"), ("ignore", "../x"), ("ignore", "a/../b"),
    ("ignore", "tab\tx"),
])
def test_rules_accepted_by_tsm_host_are_the_ones_the_manager_accepts(kind, value):
    try:
        ProjectRules(**{kind: (value,)})
        manager_ok = True
    except RulesError:
        manager_ok = False
    assert (T.rule_problem(kind, value) is None) == manager_ok


# ---------------------------------------------------------------- image


def git_archive(tmp_path, *, commit: str | None = COMMIT, version: str = "0.3.0",
                omit: str | None = None):
    path = tmp_path / "tsm.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT,
                      pax_headers={"comment": commit} if commit else {}) as tar:
        for name, data in (("server/pyproject.toml",
                            f'[project]\nname = "tsm-server"\nversion = "{version}"\n'.encode()),
                           ("deploy/server/Dockerfile", b"FROM x\n"),
                           ("scripts/fetch_mutagen.py", b"")):
            if name == omit:
                continue
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    data = path.read_bytes()
    return str(path), hashlib.sha256(data).hexdigest(), data


def image_host(tmp_path, archive) -> FakeHost:
    host = installed_host()
    assert run(host, *INSTALL) == 0
    host.file(archive[0], archive[2])
    host.changes.clear()
    return host


def test_image_build_and_rotation(tmp_path):
    archive = git_archive(tmp_path)
    host = image_host(tmp_path, archive)
    assert run(host, "image", archive[0], "--sha256", archive[1]) == 0, output(host)
    tag = f"tsm-server:0.3.0-{COMMIT[:12]}"
    assert host.images == {tag: COMMIT}
    build = next(c for c in host.changes if c[:2] == [T.DOCKER, "build"])
    assert f"AGENT_SHA256={PIN}" in build and f"REVISION={COMMIT}" in build
    assert build[-1] == "/var/tmp/tsm-build.1/src"
    fetch = next(c for c in host.changes if c[0] == T.PYTHON and "-c" not in c)
    assert fetch[fetch.index("--platform") + 1] == "linux_arm64"
    assert "/var/tmp/tsm-build.1" not in host.fs  # temporário removido
    assert env_of(host)["TSM_IMAGE"] == tag and env_of(host)["TSM_PREVIOUS_IMAGE"] == ""
    assert "reinicie: systemctl restart tsm-server" in output(host)

    second = git_archive(tmp_path, commit="f" * 40)
    host.file(second[0], second[2])
    host.images["tsm-server:velha"] = "x"
    assert run(host, "image", second[0], "--sha256", second[1]) == 0
    new = "tsm-server:0.3.0-ffffffffffff"
    assert (env_of(host)["TSM_IMAGE"], env_of(host)["TSM_PREVIOUS_IMAGE"]) == (new, tag)
    assert set(host.images) == {new, tag}  # a terceira foi removida

    assert run(host, "image", "--use-previous") == 0
    assert (env_of(host)["TSM_IMAGE"], env_of(host)["TSM_PREVIOUS_IMAGE"]) == (tag, new)
    assert env_of(host)["TSM_CAP_ARGS"].count("--cap-add") == 7


def test_image_refusals(tmp_path):
    archive = git_archive(tmp_path)
    host = image_host(tmp_path, archive)
    assert run(host, "image", archive[0], "--sha256", "0" * 64) == 3
    assert "SHA-256" in output(host) and host.unchanged()
    assert run(host, "image", "/nao/existe.tar", "--sha256", "0" * 64) == 3
    assert run(host, "image", archive[0]) == 2
    assert run(host, "image", archive[0], "--sha256", "xyz") == 2
    assert run(host, "image", "--use-previous") == 3  # sem anterior
    assert run(host, "image", archive[0], "--use-previous") == 2
    no_commit = git_archive(tmp_path, commit=None)
    host.file(no_commit[0], no_commit[2])
    assert run(host, "image", no_commit[0], "--sha256", no_commit[1]) == 3
    assert "git archive" in output(host)
    missing = git_archive(tmp_path, omit="deploy/server/Dockerfile")
    host.file(missing[0], missing[2])
    assert run(host, "image", missing[0], "--sha256", missing[1]) == 3
    assert host.unchanged()
    fresh = FakeHost()
    fresh.docker_installed()
    assert run(fresh, "image", archive[0], "--sha256", archive[1]) == 3
    assert "tsm-host install" in output(fresh)


def test_image_failures_remove_the_build_directory(tmp_path):
    archive = git_archive(tmp_path)
    for prefix, message in (((T.DOCKER, "build"), "docker build falhou"),
                            ((T.PYTHON, "-s", "-c"), "hash fixado do agente")):
        host = image_host(tmp_path, archive)
        host.codes[prefix] = 1
        assert run(host, "image", archive[0], "--sha256", archive[1]) == 1
        assert message in output(host)
        assert "/var/tmp/tsm-build.1" not in host.fs
        assert env_of(host)["TSM_IMAGE"] == ""


def test_image_label_must_match_the_commit(tmp_path, monkeypatch):
    archive = git_archive(tmp_path)
    host = image_host(tmp_path, archive)
    original = host.docker

    def wrong_label(args):
        if args[:2] == ["image", "inspect"]:
            return T.Result(0, "outro\n")
        return original(args)

    monkeypatch.setattr(host, "docker", wrong_label)
    assert run(host, "image", archive[0], "--sha256", archive[1]) == 1
    assert "rótulo" in output(host)


def test_image_dry_run(tmp_path):
    archive = git_archive(tmp_path)
    host = image_host(tmp_path, archive)
    assert run(host, "image", archive[0], "--sha256", archive[1], "--dry-run") == 0
    assert host.unchanged() and not host.images
    assert "[dry-run] /usr/bin/docker build" in output(host)


def test_real_host_reads_and_dry_run_wrapper(tmp_path):
    host = T.Host(out=io.StringIO())
    assert host.read(str(tmp_path / "nao")) is None
    assert host.lstat(str(tmp_path / "nao")) is None
    assert host.listdir(str(tmp_path / "nao")) is None
    (tmp_path / "a").write_bytes(b"x")
    assert host.read(str(tmp_path / "a")) == b"x"
    assert host.lstat(str(tmp_path / "a")).kind == "file"
    assert host.lstat(str(tmp_path)).kind == "dir"
    assert host.listdir(str(tmp_path)) == ["a"]
    r = host.run([sys.executable, "-c", "print('oi')"], env=dict(os.environ))
    assert (r.code, r.out.strip()) == (0, "oi")
    assert host.run(["comando-que-nao-existe-tsm"], env=dict(os.environ)).code == 127
    host.rmtree(str(tmp_path / "nao"))
    host.remove(str(tmp_path / "nao"))
    dry = T.DryRunHost(host)
    dry.write(str(tmp_path / "b"), b"y", mode=0o644)
    dry.remove(str(tmp_path / "a"))
    dry.move(str(tmp_path / "a"), str(tmp_path / "c"))
    assert not (tmp_path / "b").exists() and (tmp_path / "a").exists()
    assert "[dry-run] gravaria" in host.out.getvalue()
    assert "[dry-run] moveria" in host.out.getvalue()
    assert host.same_fs(str(tmp_path / "a"), str(tmp_path))
    (tmp_path / "d").mkdir()
    host.move(str(tmp_path / "a"), str(tmp_path / "d" / "a"))
    assert (tmp_path / "d" / "a").read_bytes() == b"x" and not (tmp_path / "a").exists()
    assert len(host.now()) == 16 and host.now().endswith("Z")
