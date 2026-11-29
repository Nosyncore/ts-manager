"""Entrypoint do contêiner do servidor (``deploy/server/tsm-entrypoint``) com sistema falso.

O ``FakeSystem`` simula descritores de diretório, arquivos (com links), usuários, grupos,
os comandos (``ssh-keygen``, ``sshd -t``, ``migrate``) e os processos supervisionados
(saídas, sinais, relógio). Assim, o preparo do estado, cada recusa e a supervisão são
verificados sem root e sem Docker.
"""

from __future__ import annotations

import errno
import importlib.machinery
import importlib.util
import io
import json
import posixpath
import signal
import sys
from dataclasses import dataclass, field

import pytest

from tests.conftest import REPO_ROOT
from tests.unit.test_provision_helper import H as HELPER

ENTRYPOINT_PATH = REPO_ROOT / "deploy" / "server" / "tsm-entrypoint"
TEMPLATE_PATH = REPO_ROOT / "deploy" / "server" / "provision.json"


def _load_entrypoint():
    loader = importlib.machinery.SourceFileLoader("tsm_entrypoint", str(ENTRYPOINT_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


E = _load_entrypoint()

MGR = 19000
GIDS = {"root": 0, "tsm-manager": MGR, "tsm-devices": 19001, "tsm-readers": 19002,
        "tsm-ws": 19003}
KEY = "/srv/ts/ssh/ssh_host_ed25519_key"
PUB_LINE = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVudHJ5cG9pbnRob3N0a2V5dGVzdDAwMDAwMDAw"
OTHER_LINE = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG90aGVyaG9zdGtleXRlc3QwMDAwMDAwMDAwMDAw"
CONFIG = {"version": 2, "root": "/srv/ts", "shared_group": "tsm-readers",
          "workspace_group": "tsm-ws", "provisioner": {"mode": "sudo"},
          "projects": [{"id": "demo"}, {"id": "otserv"}]}
MANAGER_ENV = {"HOME": "/home/tsm-manager", "USER": "tsm-manager", "LOGNAME": "tsm-manager",
               "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONUNBUFFERED": "1"}
MANAGER = E.Identity(MGR, MGR, (MGR, 19002, 19003), MANAGER_ENV)
SSHD_ARGV = ["/usr/sbin/sshd", "-D", "-e"]
SERVE_ARGV = ["/opt/tsm-venv/bin/tsm-manager", "serve", "--config", "/srv/ts/etc/manager.json"]
MIGRATE_ARGV = ["/opt/tsm-venv/bin/tsm-manager", "migrate", "--config",
                "/srv/ts/etc/manager.json"]
RECONCILE_ARGV = ["/opt/tsm-venv/bin/tsm-manager", "reconcile", "--config",
                  "/srv/ts/etc/manager.json"]


@dataclass
class Node:
    kind: str
    uid: int = 0
    gid: int = 0
    mode: int = 0o755
    data: bytes = b""


@dataclass
class FakeSystem:
    nodes: dict = field(default_factory=dict)
    euid: int = 0
    template: bytes | None = None
    fds: dict = field(default_factory=dict)
    next_fd: int = 3
    calls: list = field(default_factory=list)
    codes: dict = field(default_factory=dict)      # ("sshd", "-t") etc. → código
    events: list = field(default_factory=list)     # ("exit", nome, código) | ("signal", n)
    pending: list = field(default_factory=list)
    stubborn: set = field(default_factory=set)
    spawn_fail: set = field(default_factory=set)
    children: dict = field(default_factory=dict)   # pid → nome
    alive: set = field(default_factory=set)
    handler: object = None
    clock: float = 100.0
    next_pid: int = 41
    log_error: OSError | None = None
    datagrams: list = field(default_factory=list)  # (bytes, uid) para o relay
    threads: list = field(default_factory=list)

    def __post_init__(self) -> None:
        for path in ("/", "/srv", "/srv/ts", "/etc", "/etc/tsm"):
            self.nodes.setdefault(path, Node("dir"))
        if self.template is None:
            self.template = TEMPLATE_PATH.read_bytes()

    # --------------------------------------------------------- arquivos

    @property
    def changes(self) -> list:
        return [c for c in self.calls if c[0] in ("mkdir", "chmod", "chown", "rename",
                                                    "write", "unlink", "rmdir")]

    def _path(self, fd: int, name: str) -> str:
        assert "/" not in name
        return posixpath.join(self.fds[fd], name)

    def _open(self, path: str, *, directory: bool) -> int:
        node = self.nodes.get(path)
        if node is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        if node.kind == "link":
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        if directory and node.kind != "dir":
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory")
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = path
        return fd

    def geteuid(self) -> int:
        return self.euid

    def open_dir(self, path: str) -> int:
        return self._open(path, directory=True)

    def open_subdir(self, fd: int, name: str) -> int:
        return self._open(self._path(fd, name), directory=True)

    def close(self, fd: int) -> None:
        del self.fds[fd]

    def fstat(self, fd: int):
        n = self.nodes[self.fds[fd]]
        return E.Stat(n.kind, n.uid, n.gid, n.mode)

    def lstat_at(self, fd: int, name: str):
        n = self.nodes.get(self._path(fd, name))
        return None if n is None else E.Stat(n.kind, n.uid, n.gid, n.mode)

    def listdir(self, fd: int) -> list[str]:
        base = self.fds[fd]
        return [posixpath.basename(p) for p in self.nodes
                if posixpath.dirname(p) == base and p != base]

    def mkdir_at(self, fd: int, name: str, mode: int) -> None:
        path = self._path(fd, name)
        if path in self.nodes:
            raise FileExistsError(errno.EEXIST, "File exists")
        self.calls.append(("mkdir", path, mode))
        self.nodes[path] = Node("dir", 0, 0, mode)

    def rmdir_at(self, fd: int, name: str) -> None:
        path = self._path(fd, name)
        assert not [p for p in self.nodes if p.startswith(path + "/")], "rmdir de não vazio"
        self.calls.append(("rmdir", path))
        del self.nodes[path]

    def set_mode_owner_at(self, fd: int, name: str, mode: int, uid: int, gid: int) -> None:
        path = self._path(fd, name)
        node = self.nodes[path]
        assert node.kind != "link"
        self.calls.append(("chmod", path, mode))
        self.calls.append(("chown", path, uid, gid))
        node.mode, node.uid, node.gid = mode, uid, gid

    def read_at(self, fd: int, name: str, limit: int) -> bytes:
        node = self.nodes[self._path(fd, name)]
        if node.kind == "link":
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        if len(node.data) > limit:
            raise E.Refused(f"{name}: maior que {limit} bytes")
        return node.data

    def read_file(self, path: str) -> bytes:
        assert path == E.PROVISION_TEMPLATE
        if self.template == b"":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return self.template

    def write_at(self, fd: int, name: str, data: bytes, mode: int) -> None:
        path = self._path(fd, name)
        if path in self.nodes:
            raise FileExistsError(errno.EEXIST, "File exists")
        self.calls.append(("write", path, mode))
        self.nodes[path] = Node("file", 0, 0, mode, data)

    def unlink_at(self, fd: int, name: str) -> None:
        path = self._path(fd, name)
        self.calls.append(("unlink", path))
        del self.nodes[path]

    def rename_at(self, src_fd: int, src: str, dst_fd: int, dst: str) -> None:
        a, b = self._path(src_fd, src), self._path(dst_fd, dst)
        self.calls.append(("rename", a, b))
        self.nodes[b] = self.nodes.pop(a)

    def getpwnam(self, name: str):
        return {"root": (0, 0, "/root"), "tsm-manager": (MGR, MGR, "/home/tsm-manager")
                }.get(name)

    def getgrnam(self, name: str):
        return GIDS.get(name)

    def getgrouplist(self, name: str, gid: int):
        assert (name, gid) == ("tsm-manager", MGR)
        return (MGR, 19002, 19003)

    # --------------------------------------------------------- comandos

    def run(self, argv, identity=None, *, capture=False):
        self.calls.append(("run", list(argv), identity))
        tool = posixpath.basename(argv[0])
        if tool == "ssh-keygen":
            return self._keygen(argv[1:])
        return self.codes.get((tool, argv[1]), 0), b""

    def _keygen(self, args):
        path = args[args.index("-f") + 1]
        if "-y" in args:
            code = self.codes.get(("ssh-keygen", "-y"), 0)
            return code, (self.nodes[path].data + b"\n" if code == 0 else b"")
        if "-l" in args:
            code = self.codes.get(("ssh-keygen", "-l"), 0)
            return code, (b"256 SHA256:Zm9vYmFy no comment (ED25519)\n" if code == 0 else b"")
        code = self.codes.get(("ssh-keygen", "-q"), 0)
        if code == 0:
            # a privada guarda a pública derivada (o "-y" falso devolve esse conteúdo)
            self.nodes[path] = Node("file", 0, 0, 0o600, PUB_LINE)
            self.nodes[path + ".pub"] = Node("file", 0, 0, 0o644, PUB_LINE + b" \n")
        else:
            self.nodes[path] = Node("file", 0, 0, 0o600, b"")
        return code, b""

    # --------------------------------------------------------- processos

    def spawn(self, argv, identity=None):
        name = "sshd" if argv[0].endswith("sshd") else "manager"
        self.calls.append(("spawn", list(argv), identity))
        if name in self.spawn_fail:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        pid = self.next_pid
        self.next_pid += 1
        self.children[pid] = name
        self.alive.add(pid)
        return pid

    def _pid(self, name: str) -> int:
        return next(p for p, n in self.children.items() if n == name)

    def wait_child(self, block: bool):
        if self.pending:
            pid, code = self.pending.pop(0)
            self.alive.discard(pid)
            return pid, code
        if self.events:
            event = self.events.pop(0)
            if event[0] == "signal":
                self.handler(event[1])
                return self.wait_child(block)
            if event[0] == "foreign":
                return event[1], 0
            pid = self._pid(event[1])
            self.alive.discard(pid)
            return pid, event[2]
        assert not block, "espera bloqueante sem nenhum processo para encerrar"
        return None

    def kill(self, pid: int, sig: int) -> None:
        self.calls.append(("kill", self.children[pid], sig))
        if pid in self.alive and pid not in [p for p, _ in self.pending]:
            if sig == E.SIGKILL or self.children[pid] not in self.stubborn:
                self.pending.append((pid, -sig))

    def on_signals(self, handler) -> None:
        self.handler = handler

    def monotonic(self) -> float:
        return self.clock

    def sleep(self, seconds: float) -> None:
        self.clock += seconds

    # --------------------------------------------------------- log do sistema

    def time(self) -> float:
        return 1_796_000_000.0  # 2026-11-30T00:53:20Z

    def log_socket(self, path: str):
        self.calls.append(("log_socket", path))
        if self.log_error is not None:
            raise self.log_error
        return "sock"

    def recv_log(self, sock):
        assert sock == "sock"
        if not self.datagrams:
            raise OSError(errno.EBADF, "Bad file descriptor")
        return self.datagrams.pop(0)

    def user_name(self, uid: int):
        return {0: "root", MGR: "tsm-manager", 20000: "tsm-d-0123456789ab"}.get(uid)

    def start_thread(self, target) -> None:
        self.threads.append(target)


def layout(sys_: FakeSystem, *, config: dict | None = CONFIG, key: bool = True) -> FakeSystem:
    """Estado já preparado por uma subida anterior."""
    for name, uid, mode in (("manager", MGR, 0o700), ("projects", MGR, 0o755),
                            ("ssh", 0, 0o755), ("etc", 0, 0o755), ("tls", 0, 0o755),
                            ("backups", 0, 0o700)):
        sys_.nodes[f"/srv/ts/{name}"] = Node("dir", uid, uid, mode)
    sys_.nodes["/srv/ts/manager/logs"] = Node("dir", 0, MGR, 0o750)
    if key:
        sys_.nodes[KEY] = Node("file", 0, 0, 0o600, PUB_LINE)
        sys_.nodes[KEY + ".pub"] = Node("file", 0, 0, 0o644, PUB_LINE + b" root@build\n")
    if config is not None:
        sys_.nodes["/srv/ts/etc/manager.json"] = Node("file", 0, MGR, 0o640,
                                                      json.dumps(config).encode())
    return sys_


def ready(**kw) -> FakeSystem:
    return layout(FakeSystem(**kw))


def refused(sys_: FakeSystem, *, require_config: bool = True) -> str:
    before = {p: (n.kind, n.uid, n.gid, n.mode, n.data) for p, n in sys_.nodes.items()}
    with pytest.raises(E.Refused) as exc:
        E.prepare(sys_, io.StringIO(), require_config=require_config)
    assert sys_.changes == [], "recusa alterou o estado"
    assert {p: (n.kind, n.uid, n.gid, n.mode, n.data) for p, n in sys_.nodes.items()} == before
    assert sys_.fds == {}, "descritor aberto depois da recusa"
    return str(exc.value)


# ---------------------------------------------------------------- constantes


def test_constants_match_the_helper_and_the_image_files():
    assert f"{E.PROVISION_DIR}/{E.PROVISION_NAME}" == HELPER.CONFIG_PATH
    template = json.loads(TEMPLATE_PATH.read_text("utf-8"))
    assert template["root"] == E.ROOT == "/srv/ts"
    assert "projects" not in template
    assert E.CONFIG_PATH == "/srv/ts/etc/manager.json"
    dockerfile = (REPO_ROOT / "deploy" / "server" / "Dockerfile").read_text("utf-8")
    for path in (E.PROVISION_TEMPLATE, "/usr/local/sbin/tsm-entrypoint", "/opt/tsm-venv"):
        assert path in dockerfile, path
    assert E.MANAGER_BIN == "/opt/tsm-venv/bin/tsm-manager"


# ---------------------------------------------------------------- estado


def test_first_prepare_creates_the_layout_and_the_host_key():
    sys_, out = FakeSystem(), io.StringIO()
    assert E.prepare(sys_, out, require_config=False) is False
    tmp = "/srv/ts/ssh/.host-key.tmp"
    expected = []
    for name, uid, mode in (("manager", MGR, 0o700), ("projects", MGR, 0o755),
                            ("ssh", 0, 0o755), ("etc", 0, 0o755), ("tls", 0, 0o755),
                            ("backups", 0, 0o700)):
        path = f"/srv/ts/{name}"
        expected += [("mkdir", path, 0o700), ("chmod", path, mode), ("chown", path, uid, uid)]
    logs = "/srv/ts/manager/logs"
    expected += [("mkdir", logs, 0o700), ("chmod", logs, 0o750), ("chown", logs, 0, MGR)]
    expected += [("mkdir", tmp, 0o700),
                 ("chmod", f"{tmp}/ssh_host_ed25519_key", 0o600),
                 ("chown", f"{tmp}/ssh_host_ed25519_key", 0, 0),
                 ("chmod", f"{tmp}/ssh_host_ed25519_key.pub", 0o644),
                 ("chown", f"{tmp}/ssh_host_ed25519_key.pub", 0, 0),
                 ("rename", f"{tmp}/ssh_host_ed25519_key.pub", KEY + ".pub"),
                 ("rename", f"{tmp}/ssh_host_ed25519_key", KEY),
                 ("rmdir", tmp)]
    assert sys_.changes == expected
    runs = [c[1] for c in sys_.calls if c[0] == "run"]
    assert runs == [["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f",
                     f"{tmp}/ssh_host_ed25519_key"],
                    ["/usr/bin/ssh-keygen", "-l", "-f", KEY + ".pub"]]
    assert sys_.nodes["/srv/ts/manager"] == Node("dir", MGR, MGR, 0o700)
    assert sys_.nodes[KEY].mode == 0o600 and sys_.nodes[KEY + ".pub"].mode == 0o644
    assert "/etc/tsm/provision.json" not in sys_.nodes
    assert "criado /srv/ts/manager (tsm-manager:tsm-manager 0700)" in out.getvalue()
    assert "chave de host gerada em /srv/ts/ssh (SHA256:Zm9vYmFy)" in out.getvalue()
    assert sys_.fds == {}


def test_second_prepare_only_checks():
    sys_ = FakeSystem()
    E.prepare(sys_, io.StringIO(), require_config=False)
    sys_.calls.clear()
    out = io.StringIO()
    assert E.prepare(sys_, out, require_config=False) is False
    assert sys_.changes == []
    assert [c[1] for c in sys_.calls if c[0] == "run"] == [
        ["/usr/bin/ssh-keygen", "-y", "-f", KEY]]
    assert out.getvalue() == ""


def test_missing_directory_is_created_next_to_existing_ones():
    sys_ = ready()
    del sys_.nodes["/srv/ts/projects"]
    E.prepare(sys_, io.StringIO(), require_config=True)
    assert [c for c in sys_.changes if c[0] != "write" and "provision" not in c[1]] == [
        ("mkdir", "/srv/ts/projects", 0o700), ("chmod", "/srv/ts/projects", 0o755),
        ("chown", "/srv/ts/projects", MGR, MGR)]


def test_fingerprint_unavailable_does_not_block():
    sys_, out = FakeSystem(codes={("ssh-keygen", "-l"): 1}), io.StringIO()
    E.prepare(sys_, out, require_config=False)
    assert "impressão digital indisponível" in out.getvalue()


@pytest.mark.parametrize(("node", "fragment"), [
    (None, "ausente ou não é diretório real"),
    (Node("link"), "ausente ou não é diretório real"),
    (Node("file"), "ausente ou não é diretório real"),
    (Node("dir", 1000, 0, 0o755), "encontrado dir 1000:0 0755"),
    (Node("dir", 0, 5, 0o755), "encontrado dir 0:5 0755"),
    (Node("dir", 0, 0, 0o775), "sem escrita de grupo e outros"),
    (Node("dir", 0, 0, 0o757), "sem escrita de grupo e outros"),
])
def test_root_is_refused(node, fragment):
    sys_ = FakeSystem()
    if node is None:
        del sys_.nodes["/srv/ts"]
    else:
        sys_.nodes["/srv/ts"] = node
    assert fragment in refused(sys_, require_config=False)


@pytest.mark.parametrize(("name", "node", "fragment"), [
    ("manager", Node("dir", 0, 0, 0o700), "encontrado dir 0:0 0700"),
    ("manager", Node("dir", MGR, MGR, 0o755), "encontrado dir 19000:19000 0755"),
    ("manager", Node("file", MGR, MGR, 0o700), "encontrado file"),
    ("projects", Node("link", 0, 0, 0o777), "encontrado link"),
    ("ssh", Node("dir", 0, 0, 0o700), "/srv/ts/ssh: esperado dir root:root (0:0) 0755"),
    ("etc", Node("dir", MGR, MGR, 0o755), "/srv/ts/etc: esperado dir root:root"),
    ("backups", Node("dir", 0, 0, 0o755), "/srv/ts/backups: esperado dir root:root (0:0) 0700"),
    ("backups", Node("dir", MGR, MGR, 0o700), "encontrado dir 19000:19000 0700"),
])
def test_directory_with_another_owner_mode_or_type_is_refused(name, node, fragment):
    sys_ = ready()
    sys_.nodes[f"/srv/ts/{name}"] = node
    assert fragment in refused(sys_)


@pytest.mark.parametrize("node", [Node("dir", 0, 0, 0o700), Node("file", 0, 0, 0o600)])
def test_partial_restore_blocks_the_start(node):
    sys_ = ready()
    sys_.nodes["/srv/ts/.tsm-restore-0123abcd"] = node
    message = refused(sys_)
    assert "/srv/ts/.tsm-restore-0123abcd: restauração incompleta" in message
    assert "tsm-manager restore" in message


def test_backups_dir_is_created_when_missing_and_its_content_is_not_read():
    sys_ = ready()
    del sys_.nodes["/srv/ts/backups"]
    E.prepare(sys_, io.StringIO(), require_config=True)
    assert sys_.nodes["/srv/ts/backups"] == Node("dir", 0, 0, 0o700)
    sys_.nodes["/srv/ts/backups/tsm-backup-x.tar"] = Node("file", 0, 0, 0o600)
    sys_.calls.clear()
    E.prepare(sys_, io.StringIO(), require_config=True)
    assert [c for c in sys_.changes if "/srv/ts/backups" in c[1]] == []


def test_refusal_after_missing_directories_creates_nothing():
    sys_ = FakeSystem()
    sys_.nodes["/srv/ts/etc"] = Node("dir", MGR, MGR, 0o755)
    refused(sys_, require_config=False)


@pytest.mark.parametrize(("change", "fragment"), [
    ({"priv": None}, "falta /srv/ts/ssh/ssh_host_ed25519_key"),
    ({"pub": None}, "falta /srv/ts/ssh/ssh_host_ed25519_key.pub"),
    ({"priv": Node("file", 0, 0, 0o644, PUB_LINE)}, "esperado file 0:0 0600"),
    ({"pub": Node("file", 1000, 0, 0o644, PUB_LINE)}, "encontrado file 1000:0 0644"),
    ({"priv": Node("link", 0, 0, 0o777)}, "encontrado link"),
    ({"pub": Node("file", 0, 0, 0o644, b"ssh-rsa AAAAB3Nza x\n")}, "esperada uma chave"),
    ({"priv": Node("file", 0, 0, 0o600, OTHER_LINE)}, "não corresponde à chave privada"),
    ({"codes": {("ssh-keygen", "-y"): 255}}, "ssh-keygen não leu a chave privada"),
])
def test_host_key_is_refused(change, fragment):
    sys_ = ready(codes=change.get("codes", {}))
    for part, path in (("priv", KEY), ("pub", KEY + ".pub")):
        if part in change:
            if change[part] is None:
                del sys_.nodes[path]
            else:
                sys_.nodes[path] = change[part]
    assert fragment in refused(sys_)


def test_leftover_of_an_interrupted_generation_is_refused():
    sys_ = layout(FakeSystem(), key=False)
    sys_.nodes["/srv/ts/ssh/.host-key.tmp"] = Node("dir", 0, 0, 0o700)
    assert "restou de uma geração interrompida" in refused(sys_)


def test_failed_generation_leaves_no_temporary():
    sys_ = layout(FakeSystem(codes={("ssh-keygen", "-q"): 1}), key=False)
    with pytest.raises(E.Refused, match="ssh-keygen falhou"):
        E.prepare(sys_, io.StringIO(), require_config=True)
    assert [p for p in sys_.nodes if p.startswith("/srv/ts/ssh/")] == []
    assert "/etc/tsm/provision.json" not in sys_.nodes
    assert sys_.fds == {}


# ---------------------------------------------------------------- config e helper


def test_config_generates_the_helper_config():
    sys_ = ready()
    sys_.nodes["/etc/tsm/.provision.json.tmp"] = Node("file", 0, 0, 0o600, b"resto")
    assert E.prepare(sys_, io.StringIO(), require_config=True) is True
    template = json.loads(TEMPLATE_PATH.read_text("utf-8"))
    data = (json.dumps({**template, "projects": ["demo", "otserv"],
                        "uid_range": [20000, 29999]}, indent=2) + "\n").encode()
    assert sys_.changes == [("unlink", "/etc/tsm/.provision.json.tmp"),
                            ("write", "/etc/tsm/.provision.json.tmp", 0o644),
                            ("rename", "/etc/tsm/.provision.json.tmp",
                             "/etc/tsm/provision.json")]
    node = sys_.nodes["/etc/tsm/provision.json"]
    assert (node.kind, node.uid, node.gid, node.mode, node.data) == ("file", 0, 0, 0o644, data)
    cfg = HELPER.parse_config(data.decode())
    assert cfg.projects == ("demo", "otserv") and cfg.root == "/srv/ts"
    assert cfg.uid_range == (20000, 29999)


def test_uid_range_of_the_config_goes_to_the_helper():
    sys_ = ready()
    sys_.nodes["/srv/ts/etc/manager.json"].data = json.dumps(
        {**CONFIG, "provisioner": {"mode": "sudo", "uid_range": [30000, 30100]}}).encode()
    assert E.prepare(sys_, io.StringIO(), require_config=True) is True
    data = sys_.nodes["/etc/tsm/provision.json"].data.decode()
    assert HELPER.parse_config(data).uid_range == (30000, 30100)


@pytest.mark.parametrize(("value", "fragment"), [
    ([20000], "deve ser [início, fim]"),
    ("20000-29999", "deve ser [início, fim]"),
    ([20000, "29999"], "deve ser [início, fim]"),
    ([True, 29999], "deve ser [início, fim]"),
    ([999, 29999], "1000 <= início <= fim <= 60000"),
    ([20000, 60001], "1000 <= início <= fim <= 60000"),
    ([29999, 20000], "1000 <= início <= fim <= 60000"),
    ([18000, 20000], "uid_range 18000-20000 contém o ID fixo 19000 da imagem"),
    ([19002, 19002], "contém o ID fixo 19002 da imagem"),
])
def test_invalid_uid_range_is_refused(value, fragment):
    sys_ = ready()
    sys_.nodes["/srv/ts/etc/manager.json"].data = json.dumps(
        {**CONFIG, "provisioner": {"mode": "sudo", "uid_range": value}}).encode()
    assert fragment in refused(sys_)
    assert "/etc/tsm/provision.json" not in sys_.nodes


def test_provisioner_that_is_not_an_object_uses_the_default_range():
    template = json.loads(TEMPLATE_PATH.read_text("utf-8"))
    data = E.provision_for({**CONFIG, "provisioner": "sudo"}, template)
    assert json.loads(data)["uid_range"] == [20000, 29999]


def test_reserved_ids_skip_what_the_image_lacks():
    sys_ = ready()
    template = json.loads(TEMPLATE_PATH.read_text("utf-8"))
    assert E.reserved_ids(sys_, template) == {19000, 19001, 19002, 19003}
    sys_.getpwnam = lambda name: None
    sys_.getgrnam = lambda name: None
    assert E.reserved_ids(sys_, {**template, "devices_group": 7}) == frozenset()


def test_prepare_without_config_is_fine_and_run_requires_it():
    sys_ = layout(FakeSystem(), config=None)
    assert E.prepare(sys_, io.StringIO(), require_config=False) is False
    assert "config ausente: /srv/ts/etc/manager.json" in refused(sys_)
    fresh = FakeSystem()
    assert "config ausente" in refused(fresh)


@pytest.mark.parametrize(("node", "fragment"), [
    (Node("file", 0, MGR, 0o644), "encontrado file 0:19000 0644"),
    (Node("file", MGR, MGR, 0o640), "encontrado file 19000:19000 0640"),
    (Node("file", 0, 0, 0o640), "esperado file root:tsm-manager (0:19000) 0640"),
    (Node("link", 0, 0, 0o777), "encontrado link"),
    (Node("dir", 0, MGR, 0o640), "encontrado dir"),
])
def test_config_with_another_owner_or_mode_is_refused(node, fragment):
    sys_ = ready()
    sys_.nodes["/srv/ts/etc/manager.json"] = node
    assert fragment in refused(sys_)


@pytest.mark.parametrize(("data", "fragment"), [
    (b"{", "JSON inválido"),
    (b"[]", "esperado objeto JSON"),
    (b"x" * (1024 * 1024 + 1), "maior que"),
    (json.dumps({**CONFIG, "root": "/srv/outro"}).encode(), "root deve ser /srv/ts"),
    (json.dumps({**CONFIG, "shared_group": "users"}).encode(), "shared_group deve ser"),
    (json.dumps({**CONFIG, "workspace_group": None}).encode(), "workspace_group deve ser"),
    (json.dumps({**CONFIG, "projects": []}).encode(), "lista não vazia"),
    (json.dumps({k: v for k, v in CONFIG.items() if k != "projects"}).encode(),
     "lista não vazia"),
    (json.dumps({**CONFIG, "projects": ["demo"]}).encode(), "inválido ou repetido"),
    (json.dumps({**CONFIG, "projects": [{"id": "Demo"}]}).encode(), "inválido ou repetido"),
    (json.dumps({**CONFIG, "projects": [{"id": "../x"}]}).encode(), "inválido ou repetido"),
    (json.dumps({**CONFIG, "projects": [{"id": "demo\n"}]}).encode(),
     "inválido ou repetido"),
    (json.dumps({**CONFIG, "projects": [{"id": "a"}, {"id": "a"}]}).encode(),
     "inválido ou repetido"),
])
def test_config_content_is_refused(data, fragment):
    sys_ = ready()
    sys_.nodes["/srv/ts/etc/manager.json"].data = data
    assert fragment in refused(sys_)


@pytest.mark.parametrize(("template", "fragment"), [
    (b"", "modelo do helper ilegível"),
    (b"{", "modelo do helper ilegível"),
    (b"[]", "modelo do helper inválido"),
    (json.dumps({"root": "/srv/ts", "shared_group": "a", "workspace_group": "b",
                 "projects": ["demo"]}).encode(), "modelo do helper inválido"),
    (json.dumps({"root": "/srv/ts", "shared_group": "a"}).encode(), "modelo do helper inválido"),
])
def test_invalid_image_template_is_refused(template, fragment):
    sys_ = ready(template=template)
    assert fragment in refused(sys_)


def test_missing_image_account_is_refused():
    sys_ = ready()
    sys_.getgrnam = lambda name: None
    assert "ausente na imagem" in refused(sys_)
    sys_ = ready()
    sys_.getpwnam = lambda name: None
    assert "ausente na imagem" in refused(sys_)


def test_config_group_missing_from_the_image_is_refused():
    sys_ = ready()
    real = sys_.getgrnam
    calls = []

    def getgrnam(name):
        calls.append(name)
        # os grupos dos diretórios existem; o da config, conferido depois, não
        return None if len(calls) > len(E.DIRS) + len(E.SUBDIRS) else real(name)

    sys_.getgrnam = getgrnam
    assert "grupo ausente na imagem: tsm-manager" in refused(sys_)


def test_must_run_as_root():
    sys_ = ready(euid=19000)
    assert refused(sys_) == "precisa rodar como root"



# ---------------------------------------------------------------- TLS

TLS_CONFIG = {**CONFIG, "api": {"host": "0.0.0.0", "port": 8443,
                                "tls_cert": "/srv/ts/tls/server.crt",
                                "tls_key": "/srv/ts/tls/server.key"}}


def with_tls(*, ca_dir: bool = True, ca_key: bool = True) -> FakeSystem:
    sys_ = layout(FakeSystem(), config=TLS_CONFIG)
    sys_.nodes["/srv/ts/tls/server.crt"] = Node("file", 0, 0, 0o644, b"cert")
    sys_.nodes["/srv/ts/tls/server.key"] = Node("file", 0, MGR, 0o640, b"key")
    sys_.nodes["/srv/ts/tls/ca.crt"] = Node("file", 0, 0, 0o644, b"ca")
    if ca_dir:
        sys_.nodes["/srv/ts/tls/ca"] = Node("dir", 0, 0, 0o700)
        if ca_key:
            sys_.nodes["/srv/ts/tls/ca/ca.key"] = Node("file", 0, 0, 0o600, b"ca key")
    return sys_


@pytest.mark.parametrize("kw", [{}, {"ca_key": False}, {"ca_dir": False}])
def test_tls_files_are_checked_and_the_ca_key_is_optional(kw):
    sys_ = with_tls(**kw)
    assert E.prepare(sys_, io.StringIO(), require_config=True) is True
    assert [c for c in sys_.changes if "/srv/ts/tls" in c[1]] == []
    assert sys_.fds == {}


def test_first_prepare_without_tls_creates_an_empty_tls_dir():
    sys_ = FakeSystem()
    E.prepare(sys_, io.StringIO(), require_config=False)
    assert sys_.nodes["/srv/ts/tls"] == Node("dir", 0, 0, 0o755)
    assert not any(path.startswith("/srv/ts/tls/") for path in sys_.nodes)


def test_tls_dir_missing_is_refused_with_the_command():
    sys_ = with_tls()
    for path in [p for p in sys_.nodes if p.startswith("/srv/ts/tls")]:
        del sys_.nodes[path]
    message = refused(sys_)
    assert "/srv/ts/tls ausente" in message and "tsm-manager tls init" in message


@pytest.mark.parametrize("name", ["server.crt", "server.key", "ca.crt"])
def test_missing_tls_file_is_refused(name):
    sys_ = with_tls()
    del sys_.nodes[f"/srv/ts/tls/{name}"]
    message = refused(sys_)
    assert f"/srv/ts/tls/{name} ausente; gere com 'tsm-manager tls init" in message


@pytest.mark.parametrize("path, node, fragment", [
    ("server.crt", Node("file", 0, 0, 0o666), "server.crt: esperado file root:root (0:0) 0644"),
    ("server.crt", Node("link", 0, 0, 0o777), "encontrado link"),
    ("server.key", Node("file", 0, 0, 0o640), "server.key: esperado file root:tsm-manager"),
    ("server.key", Node("file", MGR, MGR, 0o640), "encontrado file 19000:19000 0640"),
    ("server.key", Node("file", 0, MGR, 0o644), "encontrado file 0:19000 0644"),
    ("ca.crt", Node("dir", 0, 0, 0o755), "ca.crt: esperado file"),
    ("ca", Node("dir", 0, 0, 0o755), "/srv/ts/tls/ca: esperado dir root:root (0:0) 0700"),
    ("ca", Node("link", 0, 0, 0o777), "/srv/ts/tls/ca: esperado dir"),
    ("ca/ca.key", Node("file", 0, 0, 0o644), "ca.key: esperado file root:root (0:0) 0600"),
    ("ca/ca.key", Node("file", MGR, 0, 0o600), "encontrado file 19000:0 0600"),
])
def test_tls_file_with_another_owner_mode_or_type_is_refused(path, node, fragment):
    sys_ = with_tls()
    sys_.nodes[f"/srv/ts/tls/{path}"] = node
    assert fragment in refused(sys_)


def test_tls_dir_with_another_owner_is_refused():
    sys_ = with_tls()
    sys_.nodes["/srv/ts/tls"] = Node("dir", MGR, MGR, 0o755)
    assert "/srv/ts/tls: esperado dir root:root" in refused(sys_)


@pytest.mark.parametrize("api", [
    {"tls_cert": "/srv/ts/outro/server.crt", "tls_key": "/srv/ts/tls/server.key"},
    {"tls_cert": "/srv/ts/tls/server.crt", "tls_key": "/etc/server.key"},
    {"tls_cert": "/srv/ts/tls/server.crt"},
])
def test_tls_paths_other_than_the_fixed_ones_are_refused(api):
    sys_ = with_tls()
    sys_.nodes["/srv/ts/etc/manager.json"].data = json.dumps({**CONFIG, "api": api}).encode()
    assert "api.tls_cert e api.tls_key devem ser /srv/ts/tls/server.crt" in refused(sys_)


def test_api_without_tls_skips_the_tls_files():
    sys_ = layout(FakeSystem(), config={**CONFIG, "api": {"host": "127.0.0.1"}})
    sys_.nodes["/srv/ts/tls"] = Node("dir", 0, 0, 0o755)
    assert E.prepare(sys_, io.StringIO(), require_config=True) is True
    assert E.tls_required(None) is False and E.tls_required({"api": "x"}) is False


def test_tls_group_missing_from_the_image_is_refused():
    sys_ = with_tls()
    real = sys_.getgrnam
    seen = []

    def getgrnam(name):
        seen.append(name)
        # o grupo existe para os diretórios e para o modelo, não para o arquivo da chave
        return None if name == "tsm-manager" and len(seen) > 10 else real(name)

    sys_.getgrnam = getgrnam
    assert "grupo ausente na imagem: tsm-manager" in refused(sys_)


# ---------------------------------------------------------------- run e supervisão


def run(sys_: FakeSystem) -> tuple[int, str]:
    out = io.StringIO()
    code = E.main([], sys_, out)
    assert sys_.fds == {}
    return code, out.getvalue()


def processes(sys_: FakeSystem) -> list:
    return [c for c in sys_.calls if c[0] in ("run", "spawn", "kill")
            and not (c[0] == "run" and c[1][0].endswith("ssh-keygen"))]


def test_run_without_config_starts_nothing():
    sys_ = layout(FakeSystem(), config=None)
    code, out = run(sys_)
    assert code == 1 and "estado recusado: config ausente" in out
    assert processes(sys_) == []


def test_run_stops_when_the_sshd_config_test_fails():
    sys_ = ready(codes={("sshd", "-t"): 255})
    code, out = run(sys_)
    assert code == 1 and "sshd -t recusou a configuração (código 255)" in out
    assert processes(sys_) == [("run", ["/usr/sbin/sshd", "-t"], None)]


def test_run_stops_when_migrate_fails():
    sys_ = ready(codes={("tsm-manager", "migrate"): 1})
    code, out = run(sys_)
    assert code == 1 and "migrate falhou (código 1); o Manager não sobe" in out
    assert processes(sys_) == [("run", ["/usr/sbin/sshd", "-t"], None),
                               ("run", MIGRATE_ARGV, MANAGER)]


def test_run_stops_when_reconcile_fails():
    sys_ = ready(codes={("tsm-manager", "reconcile"): 3})
    code, out = run(sys_)
    assert code == 1 and "reconcile falhou (código 3); o Manager não sobe" in out
    assert processes(sys_) == [("run", ["/usr/sbin/sshd", "-t"], None),
                               ("run", MIGRATE_ARGV, MANAGER),
                               ("run", RECONCILE_ARGV, MANAGER)]


def test_run_supervises_sshd_and_manager_until_one_exits():
    sys_ = ready(events=[("exit", "sshd", 255)])
    code, out = run(sys_)
    assert code == 1
    assert processes(sys_) == [
        ("run", ["/usr/sbin/sshd", "-t"], None),
        ("run", MIGRATE_ARGV, MANAGER),
        ("run", RECONCILE_ARGV, MANAGER),
        ("spawn", SSHD_ARGV, None),
        ("spawn", SERVE_ARGV, MANAGER),
        ("kill", "manager", signal.SIGTERM),
    ]
    assert "sshd e Manager em execução" in out
    assert "sshd saiu (código 255); encerrando" in out
    assert f"manager encerrado (sinal {int(signal.SIGTERM)})" in out


def test_manager_exit_stops_sshd():
    sys_ = ready(events=[("exit", "manager", -9)])
    code, out = run(sys_)
    assert code == 1 and "manager saiu (sinal 9); encerrando" in out
    assert processes(sys_)[-1] == ("kill", "sshd", signal.SIGTERM)


def test_requested_stop_is_forwarded_and_exits_zero():
    sys_ = ready(events=[("signal", signal.SIGTERM)])
    code, out = run(sys_)
    assert code == 0
    assert [c for c in processes(sys_) if c[0] == "kill"] == [
        ("kill", "sshd", signal.SIGTERM), ("kill", "manager", signal.SIGTERM)]
    assert f"sinal {int(signal.SIGTERM)} recebido; encerrando" in out


def test_second_signal_does_not_change_the_result():
    sys_ = ready(events=[("signal", signal.SIGINT), ("signal", signal.SIGTERM)],
                 stubborn={"manager"})
    code, out = run(sys_)
    assert code == 0 and out.count("recebido") == 1


def test_process_exiting_before_the_stop_request_keeps_the_failure():
    sys_ = ready(events=[("exit", "sshd", 1), ("signal", signal.SIGTERM)], stubborn={"manager"})
    code, _ = run(sys_)
    assert code == 1


def test_stubborn_process_is_killed_after_the_timeout():
    sys_ = ready(events=[("exit", "sshd", 1)], stubborn={"manager"})
    start = sys_.clock
    code, out = run(sys_)
    assert code == 1
    kills = [c for c in processes(sys_) if c[0] == "kill"]
    assert kills == [("kill", "manager", signal.SIGTERM), ("kill", "manager", E.SIGKILL)]
    assert sys_.clock - start >= E.STOP_TIMEOUT_S
    assert "manager não encerrou em 20 s; SIGKILL" in out


def test_manager_that_does_not_start_stops_sshd():
    sys_ = ready(spawn_fail={"manager"})
    code, out = run(sys_)
    assert code == 1 and "manager não iniciou (No such file or directory)" in out
    assert processes(sys_)[-1] == ("kill", "sshd", signal.SIGTERM)


def test_unknown_child_is_ignored():
    sys_ = ready(events=[("foreign", 7), ("exit", "manager", 0)])
    code, out = run(sys_)
    assert code == 1 and "manager saiu (código 0)" in out


def test_system_error_while_preparing_is_reported_without_traceback():
    sys_ = layout(FakeSystem(), config=None)
    del sys_.nodes["/srv/ts/projects"]

    def denied(fd, name, mode, uid, gid):
        raise PermissionError(1, "Operation not permitted", "/srv/ts/projects")

    sys_.set_mode_owner_at = denied
    out = io.StringIO()
    assert E.main(["prepare"], sys_, out) == 1
    assert out.getvalue() == ("tsm-entrypoint: estado não preparado: falha do sistema: "
                              "Operation not permitted (/srv/ts/projects)\n")
    sys_ = ready()
    del sys_.nodes["/srv/ts/projects"]
    sys_.set_mode_owner_at = denied
    code, text = run(sys_)
    assert code == 1 and "estado não preparado" in text
    assert processes(sys_) == []


def test_manager_identity_change_denied_stops_before_starting():
    sys_ = ready()
    real = sys_.run

    def run_denied(argv, identity=None, *, capture=False):
        if identity is not None:
            raise PermissionError(1, "Operation not permitted")
        return real(argv, identity, capture=capture)

    sys_.run = run_denied
    code, text = run(sys_)
    assert code == 1
    assert ("verificação antes da subida não executou: falha do sistema: "
            "Operation not permitted") in text
    assert not [c for c in sys_.calls if c[0] == "spawn"]


# ---------------------------------------------------------------- linha de comando


def test_prepare_command():
    sys_ = ready()
    out = io.StringIO()
    assert E.main(["prepare"], sys_, out) == 0
    assert out.getvalue() == "tsm-entrypoint: estado conferido\n"
    sys_ = layout(FakeSystem(), config=None)
    out = io.StringIO()
    assert E.main(["prepare"], sys_, out) == 0
    assert "estado conferido (sem config do Manager)" in out.getvalue()
    sys_.nodes["/srv/ts/manager"].mode = 0o755
    out = io.StringIO()
    assert E.main(["prepare"], sys_, out) == 1
    assert out.getvalue().startswith("tsm-entrypoint: estado recusado: /srv/ts/manager")


def test_explicit_run_is_the_default():
    sys_ = ready(events=[("exit", "sshd", 0)])
    assert E.main(["run"], sys_, io.StringIO()) == 1


@pytest.mark.parametrize("argv", [["x"], ["run", "x"], ["prepare", "--force"], ["--help"]])
def test_usage(argv):
    out = io.StringIO()
    assert E.main(argv, FakeSystem(), out) == 2
    assert out.getvalue() == E.USAGE


# ---------------------------------------------------------------- sistema real


def test_real_system_helpers(tmp_path):
    real = E.System()
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    assert real.read_file(str(f)) == b"abc"
    assert real._stat(f.stat()).kind == "file"
    assert real._stat(tmp_path.stat()).kind == "dir"
    assert E.System._identity_kwargs(None) == {"env": E.SSHD_ENV}
    assert E.System._identity_kwargs(MANAGER) == {
        "env": MANAGER_ENV, "user": MGR, "group": MGR, "extra_groups": [MGR, 19002, 19003]}
    t = real.monotonic()
    real.sleep(0)
    assert real.monotonic() >= t


# ---------------------------------------------------------------- manager/logs


def test_logs_dir_missing_from_an_existing_layout_is_created_alone():
    sys_ = ready()
    del sys_.nodes["/srv/ts/manager/logs"]
    out = io.StringIO()
    E.prepare(sys_, out, require_config=True)
    logs = "/srv/ts/manager/logs"
    assert [c for c in sys_.changes if c[1] == logs] == [
        ("mkdir", logs, 0o700), ("chmod", logs, 0o750), ("chown", logs, 0, MGR)]
    assert "criado /srv/ts/manager/logs (root:tsm-manager 0750)" in out.getvalue()
    assert sys_.fds == {}


@pytest.mark.parametrize("node", [Node("dir", MGR, MGR, 0o750), Node("dir", 0, MGR, 0o770),
                                  Node("dir", 0, 0, 0o750), Node("link"),
                                  Node("file", 0, MGR, 0o640)])
def test_logs_dir_with_other_owner_mode_or_type_is_refused(node):
    sys_ = ready()
    sys_.nodes["/srv/ts/manager/logs"] = node
    assert "/srv/ts/manager/logs: esperado dir root:tsm-manager" in refused(sys_)


# ---------------------------------------------------------------- relay do log


T_LOG = "2026-11-30T00:53:20Z"


@pytest.mark.parametrize(("data", "uid", "user", "expected"), [
    (b"<13>Nov 29 19:19:44 tsm-provision: create-device tsm-d-000000000001 ok", 0, "root",
     f"{T_LOG} syslog uid=0 user=root tsm-provision: create-device tsm-d-000000000001 ok"),
    (b"<36>Nov  9 01:02:03 tsm-ssh-gate: recusado motivo=shell comando=-\n", 20000,
     "tsm-d-0123456789ab",
     f"{T_LOG} syslog uid=20000 user=tsm-d-0123456789ab tsm-ssh-gate: recusado motivo=shell "
     "comando=-"),
    (b"<13>tsm-provision: falso", 65534, None,
     f"{T_LOG} syslog uid=65534 user=- tsm-provision: falso"),
    (b"sem prioridade\x00", None, None, f"{T_LOG} syslog uid=- user=- sem prioridade"),
    (b"<13>a\nb\x1b[31m\xff", 0, "root", f"{T_LOG} syslog uid=0 user=root a\\nb\\x1b[31m�"),
])
def test_syslog_line(data, uid, user, expected):
    assert E.syslog_line(data, uid, user, 1_796_000_000.0) == expected


def test_syslog_line_cuts_long_messages():
    line = E.syslog_line(b"x" * 5000, 0, "root", 0.0)
    assert line.endswith("x" * E.MAX_LOG_MESSAGE + "…")


def test_relay_writes_each_message_with_the_kernel_uid_and_stops_on_socket_error():
    sys_ = FakeSystem(datagrams=[(b"<13>tsm-provision: inspect-device - ok", 0),
                                 (b"<13>tsm-provision: forjado pela conta", 20000),
                                 (b"<85>sudo: tsm-manager : COMMAND=/x", MGR)])
    out = io.StringIO()
    relay = E.LogRelay(sys_, out)
    assert relay.start() is True
    assert sys_.calls == [("log_socket", "/dev/log")]
    [loop] = sys_.threads
    loop()  # termina no OSError do socket
    assert out.getvalue().splitlines() == [
        f"{T_LOG} syslog uid=0 user=root tsm-provision: inspect-device - ok",
        f"{T_LOG} syslog uid=20000 user=tsm-d-0123456789ab tsm-provision: forjado pela conta",
        f"{T_LOG} syslog uid={MGR} user=tsm-manager sudo: tsm-manager : COMMAND=/x"]


def test_relay_skips_a_message_it_cannot_write():
    sys_ = FakeSystem(datagrams=[(b"um", 0), (b"dois", 0)])
    names = iter([RuntimeError("passwd ilegível"), "root"])

    def user_name(_uid):
        value = next(names)
        if isinstance(value, Exception):
            raise value
        return value

    sys_.user_name = user_name
    out = io.StringIO()
    relay = E.LogRelay(sys_, out)
    relay.start()
    sys_.threads[0]()
    assert out.getvalue() == f"{T_LOG} syslog uid=0 user=root dois\n"


def test_relay_failure_does_not_stop_the_container():
    sys_ = ready(log_error=PermissionError(errno.EACCES, "Permission denied"),
                 events=[("signal", signal.SIGTERM)])
    code, out = run(sys_)
    assert code == 0
    assert "log do sistema indisponível em /dev/log (Permission denied); o contêiner segue " \
           "sem ele" in out
    assert [c[1] for c in processes(sys_) if c[0] == "spawn"] == [SSHD_ARGV, SERVE_ARGV]


def test_run_starts_the_relay_before_the_checks_and_the_children():
    sys_ = ready(events=[("signal", signal.SIGTERM)])
    run(sys_)
    order = [c[0] if c[0] != "run" else c[1][0] for c in sys_.calls
             if c[0] in ("log_socket", "run", "spawn") and not c[1][0].endswith("ssh-keygen")]
    assert order[:2] == ["log_socket", "/usr/sbin/sshd"]
    assert len(sys_.threads) == 1


def test_sshd_mode_supervises_only_the_sshd_with_the_relay():
    sys_ = layout(FakeSystem(events=[("exit", "sshd", 255)]), config=None)
    out = io.StringIO()
    code = E.main(["sshd"], sys_, out)
    assert code == 1
    assert processes(sys_) == [("spawn", SSHD_ARGV, None)]
    assert ("log_socket", "/dev/log") in sys_.calls and len(sys_.threads) == 1
    assert "tsm-entrypoint: sshd em execução" in out.getvalue()
    assert "sshd saiu (código 255); encerrando" in out.getvalue()


def test_sshd_mode_refused_state_starts_nothing():
    sys_ = ready()
    sys_.nodes["/srv/ts/manager"].mode = 0o777
    out = io.StringIO()
    assert E.main(["sshd"], sys_, out) == 1
    assert processes(sys_) == [] and sys_.threads == []
    assert "estado recusado: /srv/ts/manager" in out.getvalue()


def test_real_log_socket_refuses_a_non_socket_path(tmp_path):
    plain = tmp_path / "log"
    plain.write_text("x")
    with pytest.raises(OSError, match="não é socket"):
        E.System().log_socket(str(plain))
    assert plain.read_text() == "x"
