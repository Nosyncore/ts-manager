"""Gate de comandos e agente Mutagen pré-instalado nas contas de dispositivo (``linux/arm64``).

O sshd do contêiner força ``/usr/local/libexec/tsm-ssh-gate`` nas contas ``tsm-d-…``: só a
invocação do agente fixado roda, e o agente é o da imagem. Os cenários conferem que o
Mutagen do Windows sobe as duas sessões, sincroniza e reconecta sem sonda nem cópia do
agente, e que shell, comandos, ``scp``, ``sftp``, encaminhamentos, TTY e ``~/.ssh/rc``
ficam de fora. Um Manager por módulo, com o admin e Ana aprovados pelo ``tsm``.
"""

from __future__ import annotations

import re
import shlex
import socket
import statistics
import subprocess
import time

import pytest

from tests.integration.conftest import wait_until
from tests.integration_ssh.conftest import AGENT, AGENT_PLATFORM, GATE
from tests.integration_ssh.device_box import (
    AGENT_COMMAND,
    GATE_MESSAGE,
    GATE_REFUSED,
    BoxManager,
    BoxPc,
    approve,
    bind,
    bootstrap_admin,
    enroll,
    reaches_gate,
)
from tsm_client.adapters.mutagen import pins

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

SPELLS = "data/scripts/spells.lua"
API = "127.0.0.1:8740"
SESSION_RE = re.compile(r"Starting session: (?P<kind>.+?) for (?P<user>\S+) from ")
world: dict = {}


@pytest.fixture(scope="module")
def box(mgr_container):
    b = BoxManager(mgr_container)
    b.prepare()
    b.start()
    try:
        yield b
    finally:
        b.stop()
        mgr_container.reset()


@pytest.fixture(scope="module")
def pcs(box, tmp_path_factory, mutagen_exe, ssh_dir):
    base = tmp_path_factory.mktemp("gate-pcs")
    admin = BoxPc(base / "admin", 1, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir)
    ana = BoxPc(base / "ana", 2, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir)
    try:
        bootstrap_admin(box, admin)
        approve(admin, enroll(admin, ana, "Ana"))
        yield admin, ana
    finally:
        for pc in (admin, ana):
            pc.teardown()


def sessions(log: str, account: str) -> list[str]:
    """Tipos das sessões SSH da conta no log do sshd (``forced-command …``, ``subsystem``…)."""
    return [m["kind"] for m in SESSION_RE.finditer(log) if m["user"] == account]


def home_manifest(box: BoxManager, account: str) -> str:
    """Home da conta (fora o ``~/.mutagen``, que o agente usa) e ``/tmp``."""
    home = f"/home/{account}"
    return box.c.sh(f"find {home} -path {home}/.mutagen -prune -o -printf '%p %s %m %y\\n' | "
                    "sort; find /tmp -printf '%p %y\\n' | sort").stdout


# ---------------------------------------------------------------- agente da imagem


def test_agent_comes_from_the_image(box, pcs):
    _, ana = pcs
    c = box.c
    assert c.sh(f"stat -c '%U:%G %a' {AGENT} {GATE}").stdout.split("\n")[:2] == [
        "root:root 755", "root:root 755"]
    assert c.sh(f"sha256sum {AGENT}").stdout.split()[0] == pins.AGENT_SHA256[AGENT_PLATFORM]
    assert c.sh(f"{AGENT} version").stdout.strip() == pins.MUTAGEN_VERSION
    agents = f"/home/{ana.account}/.mutagen/agents"
    link = f"{agents}/{pins.MUTAGEN_VERSION}/mutagen-agent"
    assert c.sh(f"stat -c '%U:%G %a %F' /home/{ana.account}/.mutagen {agents} "
                f"{agents}/{pins.MUTAGEN_VERSION} {link}").stdout.splitlines() == [
        f"{ana.account}:{ana.account} 700 directory", "root:root 755 directory",
        "root:root 755 directory", "root:root 777 symbolic link"]
    assert c.sh(f"readlink {link}").stdout.strip() == AGENT
    for path in (agents, f"{agents}/{pins.MUTAGEN_VERSION}"):
        assert box.as_account(ana.account, f"test -w {path}").returncode == 1, path
    assert c.sh("grep -c '^Subsystem' /etc/ssh/sshd_config", check=False).stdout.strip() == "0"


# ---------------------------------------------------------------- Mutagen pelo gate


def test_mutagen_syncs_through_the_gate(box, pcs):
    admin, ana = pcs
    since = box.now()
    start = time.monotonic()
    for pc in (admin, ana):
        bind(pc)
    wait_until(lambda: admin.connected() and ana.connected(), 180, 1, "sessões conectadas")
    world["bind_s"] = round(time.monotonic() - start, 1)
    ana.edit(SPELLS, b"mana = 20", b"mana = 21")
    assert "publicado: r2" in ana.tsm("publish", SPELLS, "-m", "mana")[1]
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 21" in (admin.work / SPELLS).read_bytes()
    log = box.sshd_log(since)
    forced = f"forced-command (config) '{GATE}'"
    for pc in (admin, ana):
        kinds = sessions(log, pc.account)
        assert len(kinds) >= 2 and set(kinds) == {forced}, kinds
        world.setdefault("sessions", {})[pc.account] = len(kinds)
        home = f"/home/{pc.account}"
        copies = box.c.sh(f"find {home} -name '.mutagen-agent*'").stdout
        assert copies == "", copies
        link = f"{home}/.mutagen/agents/{pins.MUTAGEN_VERSION}/mutagen-agent"
        assert box.c.sh(f"stat -c %F {link}; readlink {link}").stdout.split("\n")[:2] == [
            "symbolic link", AGENT]
    assert "subsystem" not in log
    assert "tsm-ssh-gate:" not in log  # sessão permitida não é registrada pelo gate
    processes = box.c.sh(f"ps -o user=,args= -u {ana.account}").stdout
    assert f"{AGENT} synchronizer --log-level=" in processes, processes
    print(f"\nbind dos dois dispositivos: {world['bind_s']} s; sessões SSH por conta: "
          f"{world['sessions']}")


def test_mutagen_reconnects_through_the_gate(box, pcs):
    admin, ana = pcs
    wait_until(ana.connected, 120, 1, "sessões de Ana conectadas")
    since = box.now()
    box.c.sh(f"pkill -KILL -u {ana.account}")
    start = time.monotonic()
    wait_until(lambda: not ana.connected(), 60, 0.5, "queda percebida pelo Mutagen")
    wait_until(ana.connected, 180, 1, "sessões de Ana de volta")
    world["reconnect_s"] = round(time.monotonic() - start, 1)
    ana.edit(SPELLS, b"mana = 21", b"mana = 22")
    assert "publicado: r3" in ana.tsm("publish", SPELLS, "-m", "mana")[1]
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 22" in (admin.work / SPELLS).read_bytes()
    kinds = sessions(box.sshd_log(since), ana.account)
    assert len(kinds) >= 2 and set(kinds) == {f"forced-command (config) '{GATE}'"}, kinds
    print(f"\nreconexão depois de matar os agentes: {world['reconnect_s']} s "
          f"({len(kinds)} sessões SSH novas)")


# ---------------------------------------------------------------- recusas


REFUSED = [
    "id", "true", "uname -s -m", "sh -c id", "scp -t /tmp", "/usr/lib/openssh/sftp-server",
    "internal-sftp", ".mutagen/agents/0.18.1/mutagen-agent install",
    ".mutagen/agents/0.18.1/mutagen-agent forwarder --log-level=info",
    f"{AGENT_COMMAND}; touch /tmp/pwned", f"{AGENT_COMMAND} && touch /tmp/pwned",
    f"./{AGENT_COMMAND}", f"{AGENT} synchronizer --log-level=info",
    AGENT_COMMAND.replace("0.18.1", "0.18.0"), "touch /tmp/pwned",
]


@pytest.mark.parametrize("command", [None, *REFUSED])
def test_gate_refuses_everything_but_the_agent(box, pcs, command):
    _, ana = pcs
    before = home_manifest(box, ana.account)
    since = box.now()
    r = ana.ssh() if command is None else ana.ssh(command)
    assert reaches_gate(r), (r.returncode, r.stdout, r.stderr)
    assert r.returncode not in (126, 127) and r.stdout == ""
    assert home_manifest(box, ana.account) == before
    assert box.c.sh("test -e /tmp/pwned", check=False).returncode == 1
    # a recusa fica no log do servidor, com a conta pelo UID do kernel
    uid = box.c.sh(f"id -u {ana.account}").stdout.strip()
    if command is None:
        expected = "motivo=shell comando=-"
    else:
        shown = command.encode()[:64].decode()
        expected = f'motivo=comando comando="{shown}{"…" if len(command) > 64 else ""}"'
    line = f" syslog uid={uid} user={ana.account} tsm-ssh-gate: recusado {expected}"

    def logged() -> bool:
        return line in box.sshd_log(since)

    wait_until(logged, 30, 0.5, "recusa do gate no log do servidor")


def test_device_account_cannot_log_as_the_helper(box, pcs):
    _, ana = pcs
    since = box.now()
    assert box.as_account(ana.account, "logger -t tsm-provision forjado-pela-conta"
                          ).returncode == 0
    uid = box.c.sh(f"id -u {ana.account}").stdout.strip()

    def logged() -> bool:
        return (f" syslog uid={uid} user={ana.account} tsm-provision: forjado-pela-conta"
                in box.sshd_log(since))

    wait_until(logged, 30, 0.5, "linha da conta no log do servidor")


def test_scp_and_sftp_are_refused(box, pcs, tmp_path):
    _, ana = pcs
    src = tmp_path / "payload.txt"
    src.write_text("payload\n", encoding="utf-8")
    target = f"{ana.account}@127.0.0.1"
    port = str(box.c.port)
    since = box.now()
    runs = {
        "scp": [ana.tool("scp"), *ana.direct_options(), "-P", port, src.name,
                f"{target}:/tmp/payload.txt"],
        "scp -O": [ana.tool("scp"), "-O", *ana.direct_options(), "-P", port, src.name,
                   f"{target}:/tmp/payload.txt"],
        "scp download": [ana.tool("scp"), *ana.direct_options(), "-P", port,
                         f"{target}:/etc/passwd", "baixado.txt"],
    }
    batch = tmp_path / "batch.txt"
    batch.write_text("put payload.txt /tmp/payload.txt\n", encoding="utf-8")
    runs["sftp"] = [ana.tool("sftp"), *ana.direct_options(), "-P", port, "-b", batch.name,
                    target]
    results = {}
    for name, argv in runs.items():
        r = subprocess.run(argv, cwd=tmp_path, env=ana.ssh_env(), stdin=subprocess.DEVNULL,
                           capture_output=True, encoding="utf-8", errors="replace",
                           timeout=90, check=False)
        results[name] = r
        assert r.returncode != 0, (name, r.stdout, r.stderr)
    assert GATE_MESSAGE in results["scp -O"].stderr
    assert box.c.sh("test -e /tmp/payload.txt", check=False).returncode == 1
    assert not (tmp_path / "baixado.txt").exists()
    log = box.sshd_log(since)
    assert f"subsystem request for sftp by user {ana.account} failed" in log, log


def _forward(ana: BoxPc, box: BoxManager, *options: str) -> subprocess.Popen:
    port = str(box.c.port)
    return subprocess.Popen(
        [ana.tool("ssh"), *ana.direct_options(), "-o", "ExitOnForwardFailure=yes", "-N",
         *options, "-p", port, f"{ana.account}@127.0.0.1"],
        env=ana.ssh_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, encoding="utf-8", errors="replace")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _connect(port: int, greeting: bytes = b"") -> bytes:
    """Conecta na porta local do encaminhamento; devolve o que chegou até o fechamento."""
    deadline = time.monotonic() + 30
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.3)
    with s:
        received = b""
        if greeting:
            s.sendall(greeting)
        try:
            while chunk := s.recv(4096):
                received += chunk
                if greeting and received[:2] == b"\x05\x00" and len(received) == 2:
                    host, api_port = API.split(":")
                    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host)
                              + int(api_port).to_bytes(2, "big"))
        except (TimeoutError, ConnectionError):
            pass
        return received


def _finish(proc: subprocess.Popen) -> str:
    proc.terminate()
    try:
        _, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    return err


def test_forwarding_and_tty_are_refused(box, pcs):
    _, ana = pcs
    local = _free_port()
    proc = _forward(ana, box, "-L", f"127.0.0.1:{local}:{API}")
    received = _connect(local, b"GET /health HTTP/1.0\r\n\r\n")
    err = _finish(proc)
    assert b"HTTP" not in received and "administratively prohibited" in err, (received, err)

    socks = _free_port()
    proc = _forward(ana, box, "-D", f"127.0.0.1:{socks}")
    received = _connect(socks, b"\x05\x01\x00")
    err = _finish(proc)
    assert b"HTTP" not in received and "administratively prohibited" in err, (received, err)

    r = ana.ssh_as(ana.account, options=("-W", API))
    assert r.returncode == 255 and "administratively prohibited" in r.stderr, r.stderr

    proc = _forward(ana, box, "-R", f"0:{API}")
    try:
        code = proc.wait(timeout=60)
    finally:
        err = _finish(proc)
    assert code == 255 and "remote port forwarding failed" in err, (code, err)

    # TTY forçado: o sshd recusa o PTY e a sessão, se chega a abrir, é só o gate sem TTY (o
    # sshd registraria " on <tty>" no tipo da sessão)
    since = box.now()
    r = ana.ssh_as(ana.account, "true", options=("-tt",))
    assert r.returncode == 255 and "PTY allocation request failed" in r.stderr, r.stderr
    kinds = sessions(box.sshd_log(since), ana.account)
    assert set(kinds) <= {f"forced-command (config) '{GATE}'"}, kinds


def test_user_rc_is_ignored(box, pcs):
    _, ana = pcs
    script = "mkdir -p ~/.ssh && printf 'touch /tmp/rc-ran\\n' > ~/.ssh/rc && chmod 0755 ~/.ssh/rc"
    assert box.as_account(ana.account, script).returncode == 0
    try:
        assert reaches_gate(ana.ssh("true"))
        assert reaches_gate(ana.ssh())
        assert box.c.sh("test -e /tmp/rc-ran", check=False).returncode == 1
    finally:
        box.as_account(ana.account, "rm -rf ~/.ssh")


def test_gate_cost_per_connection(box, pcs):
    _, ana = pcs
    times = []
    for _ in range(10):
        start = time.monotonic()
        assert reaches_gate(ana.ssh("true"))
        times.append(time.monotonic() - start)
    gate = []
    env = f"SSH_ORIGINAL_COMMAND={shlex.quote('id')}"
    for _ in range(5):
        r = box.c.sh(f"s=$(date +%s%N); env {env} {GATE} 2>/dev/null; rc=$?; "
                     "e=$(date +%s%N); echo $rc $(( (e - s) / 1000000 ))",
                     user=ana.account)
        rc, ms = r.stdout.split()
        assert rc == str(GATE_REFUSED)
        gate.append(int(ms))
    world["ssh_ms"] = round(statistics.median(times) * 1000)
    world["gate_ms"] = statistics.median(gate)
    print(f"\nssh recusado pelo gate: mediana {world['ssh_ms']} ms (10 conexões); gate sozinho "
          f"no contêiner: mediana {world['gate_ms']} ms (5 execuções)")
