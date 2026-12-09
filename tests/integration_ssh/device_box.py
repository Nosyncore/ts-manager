"""Manager com contas de dispositivo no contêiner ``linux/arm64``, e os PCs que falam com ele.

- ``BoxManager``: o Manager ``version: 2`` com ``provisioner: sudo`` dentro do contêiner
  (como ``tests/manager/server.py`` faz no Windows): config, CLI como ``tsm-manager``,
  ``serve`` em segundo plano, leitura do banco, log do sshd e estado das contas.
- ``BoxPc``: um "PC" do ``tsm`` no Windows (``<home>`` próprio, adaptadores reais) que fala
  com a API por um relay só dele (``127.0.0.5N`` dentro do contêiner) e com o sshd pela
  config SSH gerada pelo ``tsm bind``.
- ``bootstrap_admin``, ``enroll`` e ``approve``: cadastro e aprovação pelo ``tsm`` e pela
  CLI do Manager, como o operador e o admin fazem.
- As contas de dispositivo só executam o agente Mutagen (gate de comandos): ``reaches_gate``
  distingue "autenticou e o gate recusou" de "autenticação recusada" (255), e
  ``BoxManager.as_account`` roda um comando como a conta (``docker exec -u``) para conferir
  permissões UNIX.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from tests.identity.conftest import Pc
from tests.integration.conftest import wait_until
from tests.integration_ssh.conftest import (
    API_PORT,
    ENTRYPOINT,
    SERVER_CONTEXT,
    VENV,
    MgrContainer,
    docker,
)
from tsm_client.adapters.mutagen import MutagenAdapter, SubprocessRunner, mutagen_env
from tsm_client.home import Home

CONFIG = "/srv/ts/etc/manager.json"
DATABASE = "/srv/ts/manager/manager.db"
SERVE_LOG = "/tmp/tsm-serve.log"
REMOTE_PROJECT = "/srv/ts/projects/demo"
WORKSPACES = f"{REMOTE_PROJECT}/workspaces"
SHARED = f"{REMOTE_PROJECT}/shared"
KEYS_DIR = "/etc/tsm/authorized_keys"
ACCOUNT_PREFIX = "tsm-d-"
GATE_REFUSED = 1
GATE_MESSAGE = "tsm-ssh-gate: comando não permitido"
AGENT_COMMAND = ".mutagen/agents/0.18.1/mutagen-agent synchronizer --log-level=info"


def reaches_gate(r: subprocess.CompletedProcess) -> bool:
    """Autenticou e o gate recusou o comando (o shell e os comandos nunca rodam)."""
    return r.returncode == GATE_REFUSED and GATE_MESSAGE in r.stderr


def account_of(device_id: str) -> str:
    """Conta SSH que o Manager atribui ao dispositivo na aprovação."""
    return ACCOUNT_PREFIX + device_id.replace("-", "")[:12]


class BoxManager:
    def __init__(self, c: MgrContainer) -> None:
        self.c = c

    # ------------------------------------------------------------ config e CLI

    def config(self, **provisioner: Any) -> dict[str, Any]:
        """O modelo de produção (``deploy/server/manager.json``) com o endereço SSH do teste,
        sem ``api``: a API fica em HTTP no loopback do contêiner, com os relays ``socat``."""
        data = json.loads((SERVER_CONTEXT / "manager.json").read_text("utf-8"))
        data.pop("api", None)
        data["provisioner"].update(provisioner)
        data["ssh"].update({"host": "127.0.0.1", "port": self.c.port})
        return data

    def install_config(self, data: dict[str, Any]) -> None:
        """Grava a config como o operador e confere o estado como numa subida do contêiner
        (o entrypoint gera o ``provision.json`` do helper a partir dela)."""
        self.c.sh(f"cat > {CONFIG} && chown root:tsm-manager {CONFIG} && chmod 0640 {CONFIG} "
                  f"&& {ENTRYPOINT} prepare", input=json.dumps(data))

    def cli(self, *args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
        cmd = " ".join(shlex.quote(a) for a in (f"{VENV}/tsm-manager", *args, "--config",
                                                CONFIG))
        r = self.c.sh(cmd, user="tsm-manager", check=False, timeout=600)
        assert r.returncode in ok, f"tsm-manager {args}: {r.returncode}\n{r.stdout}{r.stderr}"
        return r

    def prepare(self) -> None:
        """``/srv/ts`` vazio, config com o helper sob sudo, banco e projeto ``demo``."""
        self.c.reset()
        self.install_config(self.config())
        self.cli("migrate")
        self.cli("init-project", "--project", "demo", "--from", "/opt/demo")

    # ------------------------------------------------------------ serve

    def health(self) -> dict | None:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.c.api_port}/health",
                                        timeout=2) as r:
                return json.loads(r.read())
        except (OSError, urllib.error.URLError, ValueError):
            return None

    def pid(self) -> int | None:
        r = self.c.sh("pgrep -o -u tsm-manager -f 'tsm-manager serve'", check=False)
        return int(r.stdout.split()[0]) if r.returncode == 0 else None

    def start(self) -> None:
        self.c.sh(f": > {SERVE_LOG} && chown tsm-manager {SERVE_LOG}")
        docker("exec", "-d", "-u", "tsm-manager", self.c.name, "sh", "-c",
               f"exec {VENV}/tsm-manager serve --config {CONFIG} --port {API_PORT} "
               f">> {SERVE_LOG} 2>&1")

        def up() -> bool:
            if self.health() is not None:
                return True
            if self.pid() is None:
                raise AssertionError("serve saiu:\n" + self.serve_log())
            return False

        time.sleep(1)
        wait_until(up, 180, 0.5, "Manager no contêiner")

    def stop(self) -> None:
        self.c.sh("pkill -u tsm-manager -f 'tsm-manager serve' || true")
        wait_until(lambda: self.pid() is None, 30, 0.2, "serve encerrado")

    def restart(self) -> None:
        self.stop()
        self.start()

    def serve_log(self) -> str:
        return self.c.sh(f"cat {SERVE_LOG} 2>/dev/null || true").stdout

    # ------------------------------------------------------------ leitura

    def rows(self, sql: str, params: tuple = ()) -> list[dict]:
        """Consulta de leitura no banco (o teste nunca escreve nele)."""
        script = ("import json, sqlite3, sys\n"
                  "q = json.load(sys.stdin)\n"
                  f"db = sqlite3.connect({DATABASE!r})\n"
                  "db.row_factory = sqlite3.Row\n"
                  "print(json.dumps([dict(r) for r in db.execute(q['sql'], q['params'])]))\n")
        out = self.c.sh(f"{VENV}/python -c {shlex.quote(script)}", user="tsm-manager",
                        input=json.dumps({"sql": sql, "params": list(params)})).stdout
        return json.loads(out)

    def audit(self, event: str) -> list[dict]:
        rows = self.rows("SELECT fields FROM audit_logs WHERE event = ? ORDER BY id", (event,))
        return [json.loads(r["fields"]) for r in rows]

    def device(self, device_id: str) -> dict:
        return self.rows("SELECT * FROM devices WHERE id = ?", (device_id,))[0]

    def ops(self, device_id: str) -> list[dict]:
        return self.rows("SELECT action, status, error FROM provisioning_ops WHERE "
                         "device_id = ? ORDER BY id", (device_id,))

    def now(self) -> str:
        """Instante do contêiner, no formato do ``docker logs --since``."""
        return self.c.sh("date -u +%Y-%m-%dT%H:%M:%S.%NZ").stdout.strip()

    def sshd_log(self, since: str | None = None) -> str:
        args = ["logs", *(["--since", since] if since else []), self.c.name]
        r = docker(*args, check=False)
        return r.stdout + r.stderr

    def account_state(self, account: str) -> dict[str, Any]:
        script = (f"getent passwd {account} >/dev/null && echo exists=1 || echo exists=0; "
                  f"echo groups=$(id -nG {account} 2>/dev/null); "
                  f"echo expire=$(getent shadow {account} | cut -d: -f8); "
                  f"test -e {KEYS_DIR}/{account} && echo key=1 || echo key=0; "
                  f"echo processes=$(pgrep -c -u {account} 2>/dev/null || echo 0)")
        out = dict(line.split("=", 1) for line in self.c.sh(script).stdout.splitlines())
        return {"exists": out["exists"] == "1", "groups": set(out["groups"].split()),
                "expired": out["expire"] == "1", "key": out["key"] == "1",
                "processes": int(out["processes"].split()[0] or 0)}

    def manifest(self, path: str) -> dict[str, str]:
        return self.c.manifest(path)

    def as_account(self, account: str, script: str) -> subprocess.CompletedProcess:
        """Comando como a conta de dispositivo, dentro do contêiner (sem passar pelo SSH)."""
        return self.c.sh(script, user=account, check=False)


class BoxPc(Pc):
    """PC de teste no Windows: o ``tsm`` com ``<home>`` próprio e um relay só dele."""

    def __init__(self, root: Path, n: int, box: BoxManager, *, mutagen_exe: Path,
                 ssh_dir: Path) -> None:
        super().__init__(root, n, srv=None)  # type: ignore[arg-type]
        self.box = box
        self.mutagen_exe = mutagen_exe
        self.ssh_dir = ssh_dir

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.box.c.pc_ports[self.n]}"

    @property
    def source_in_box(self) -> str:
        """Endereço com que o Manager vê este PC (``bind`` do relay)."""
        return f"127.0.0.{50 + self.n}"

    @property
    def home_dirs(self) -> Home:
        return Home(self.home)

    def config(self) -> dict:
        return json.loads(self.home_dirs.config_path.read_text("utf-8"))

    @property
    def binding_id(self) -> str:
        return self.config()["bindings"][0]["id"]

    @property
    def device_id(self) -> str:
        return self.config()["device"]["id"]

    @property
    def fingerprint(self) -> str:
        return self.config()["device"]["fingerprint"]

    @property
    def account(self) -> str:
        return account_of(self.device_id)

    def tool(self, name: str) -> str:
        """Executável do OpenSSH do Git for Windows (``ssh``, ``scp``, ``sftp``)."""
        exe = self.ssh_dir / f"{name}.exe"
        return str(exe if exe.exists() else self.ssh_dir / name)

    def ssh_env(self) -> dict[str, str]:
        env = {"HOME": str(self.home_dirs.ssh_home), "PATH": str(self.ssh_dir), "LC_ALL": "C"}
        if os.environ.get("SYSTEMROOT"):
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        return env

    def ssh(self, *command: str, timeout: float = 90) -> subprocess.CompletedProcess:
        """``ssh`` do Git for Windows pela config gerada pelo ``tsm bind`` (alias do vínculo)."""
        return subprocess.run([self.tool("ssh"), "-F", str(self.home_dirs.ssh_config),
                               f"tsm-{self.binding_id}", *command], env=self.ssh_env(),
                              stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)

    def direct_options(self) -> list[str]:
        """Opções de ``ssh``/``scp``/``sftp`` com a chave do dispositivo, sem a config do
        ``bind`` (que anula encaminhamentos e TTY)."""
        known = self.root / "box_known_hosts"
        known.write_text("".join(f"[{self.box.c.ssh_host}]:{self.box.c.port} "
                                 f"{' '.join(k.split()[:2])}\n"
                                 for k in self.box.c.host_keys), encoding="utf-8")
        return ["-F", "none", "-i", str(self.home_dirs.key_path), "-o", "IdentitiesOnly=yes",
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={known.as_posix()}",
                "-o", "GlobalKnownHostsFile=none"]

    def ssh_as(self, account: str, *command: str, options: tuple[str, ...] = (),
               timeout: float = 90) -> subprocess.CompletedProcess:
        """``ssh`` com a chave do dispositivo para uma conta qualquer (sem vínculo)."""
        return subprocess.run(
            [self.tool("ssh"), *self.direct_options(), *options, "-p", str(self.box.c.port),
             f"{account}@{self.box.c.ssh_host}", *command],
            env=self.ssh_env(), stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False)

    def adapter(self) -> MutagenAdapter:
        home = self.home_dirs
        env = mutagen_env(home.mutagen_data, ssh_path=self.ssh_dir, ssh_home=home.ssh_home)
        return MutagenAdapter(self.mutagen_exe, SubprocessRunner(env))

    def sessions(self) -> dict[str, Any]:
        """Sessões Mutagen do vínculo, por papel (``upload``/``download``)."""
        out = {}
        for s in self.adapter().list_sessions():
            role = "upload" if s.name.endswith("-up") else "download"
            out[role] = s
        return out

    def connected(self) -> bool:
        sessions = self.sessions()
        return len(sessions) == 2 and all(s.alpha.connected and s.beta.connected
                                          for s in sessions.values())

    def edit(self, rel: str, old: bytes, new: bytes) -> None:
        p = self.work / rel
        data = p.read_bytes()
        assert old in data, (rel, old)
        p.write_bytes(data.replace(old, new, 1))

    def teardown(self) -> None:
        if self.home_dirs.config_path.exists():
            self.tsm("teardown", "--stop-daemon", expect=None)
        self.adapter().daemon_stop()


# ---------------------------------------------------------------- fluxos


def bootstrap_admin(box: BoxManager, pc: BoxPc) -> dict:
    """Operador na CLI: convite de bootstrap → ``tsm enroll`` → aprovação com o fingerprint."""
    boot = json.loads(box.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = pc.json("enroll", "--manager", pc.url, "--invite", boot["code"], "--name", "Admin")
    box.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    return res


def enroll(admin: BoxPc, pc: BoxPc, name: str, *, for_user: str | None = None) -> dict:
    """Admin cria o convite pelo ``tsm``; o PC se cadastra (fica pendente)."""
    extra = ["--for-user", for_user] if for_user else []
    inv = admin.json("admin", "invite", "create", "--project", "demo", *extra)
    args = ["enroll", "--manager", pc.url, "--invite", inv["code"]]
    if for_user is None:
        args += ["--name", name]
    return pc.json(*args, "--device-name", f"pc-{name.lower()}")


def approve(admin: BoxPc, res: dict) -> None:
    admin.tsm("admin", "requests", "approve", res["device_id"], "--fingerprint",
              res["fingerprint"])


def bind(pc: BoxPc) -> dict:
    """``tsm bind`` (roda o ``init``, com o cache padrão do ``<home>``)."""
    return pc.json("bind", "--project", "demo", "--local", str(pc.work), "--wait", "300")
