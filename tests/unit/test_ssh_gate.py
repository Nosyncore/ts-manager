"""Gate de comandos SSH (``server/helper/tsm-ssh-gate``) no processo, sem sshd."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import sys
from types import SimpleNamespace

import pytest

from tests.conftest import REPO_ROOT
from tests.unit.test_provision_helper import H as HELPER
from tsm_client.adapters.mutagen import pins

GATE_PATH = REPO_ROOT / "server" / "helper" / "tsm-ssh-gate"


def _load_gate():
    loader = importlib.machinery.SourceFileLoader("tsm_ssh_gate", str(GATE_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


G = _load_gate()
AGENT = ".mutagen/agents/0.18.1/mutagen-agent"
OK = f"{AGENT} synchronizer --log-level=info"
PW = SimpleNamespace(pw_name="tsm-d-0123456789ab", pw_dir="/home/tsm-d-0123456789ab")


def test_constants_match_the_pinned_version_and_the_helper():
    assert G.AGENT_VERSION == pins.MUTAGEN_VERSION == HELPER.AGENT_VERSION
    assert G.AGENT_PATH == HELPER.AGENT_PATH == "/usr/local/lib/tsm/mutagen-agent"
    assert G.REQUESTED_AGENT == AGENT
    assert G.EXIT_REFUSED not in (126, 127) and G.EXIT_UNAVAILABLE not in (126, 127)


@pytest.mark.parametrize("level", ["disabled", "error", "warn", "info", "debug", "trace"])
def test_allows_only_the_agent_of_the_image(level):
    decision = G.decide(f"{AGENT} synchronizer --log-level={level}", tty=False, uid=20000)
    assert decision == G.Allow(("/usr/local/lib/tsm/mutagen-agent", "synchronizer",
                                f"--log-level={level}"))


REFUSED = [
    "", " ", "id", "true", "sh", "sh -c id", "/bin/sh", "bash -i", "uname -s -m",
    "scp -t /tmp", "scp -f /etc/passwd", "/usr/lib/openssh/sftp-server", "internal-sftp",
    "sftp", "rsync --server -e.LsfxC . /tmp",
    f"{AGENT}", f"{AGENT} install", f"{AGENT} version", f"{AGENT} legal",
    f"{AGENT} forwarder --log-level=info", f"{AGENT} synchronizer",
    f"{AGENT} synchronizer --log-level=verbose", f"{AGENT} synchronizer --log-level=",
    f"{AGENT} synchronizer --log-level info", f"{AGENT} synchronizer --log-level=INFO",
    f"{AGENT}  synchronizer --log-level=info", f"{OK} ", f" {OK}", f"{OK}\n", f"{OK}\t",
    f"{OK} --help", f"{OK}; id", f"{OK} && id", f"{OK} | sh", f"{OK} $(id)", f"{OK} `id`",
    f"'{AGENT}' synchronizer --log-level=info", f"\"{AGENT}\" synchronizer --log-level=info",
    f"./{AGENT} synchronizer --log-level=info", f"~/{AGENT} synchronizer --log-level=info",
    "/usr/local/lib/tsm/mutagen-agent synchronizer --log-level=info",
    "/home/tsm-d-0123456789ab/" + OK,
    ".mutagen/agents/0.18.0/mutagen-agent synchronizer --log-level=info",
    ".mutagen/agents/0.18.2/mutagen-agent synchronizer --log-level=info",
    ".mutagen/agents/../agents/0.18.1/mutagen-agent synchronizer --log-level=info",
    ".mutagen-agent0123 install", "chmod +x .mutagen-agent0123",
    f"{OK}\x00", f"{OK}\r", "x" * 300, OK + " " + "x" * 300,
    "synchronizer --log-level=info", "mutagen-agent synchronizer --log-level=info",
]


@pytest.mark.parametrize("command", REFUSED)
def test_refuses_everything_else(command):
    assert isinstance(G.decide(command, tty=False, uid=20000), G.Refuse)


@pytest.mark.parametrize(("original", "tty", "uid", "reason"), [
    (None, False, 20000, "shell"),
    (OK, True, 20000, "tty"),
    (OK, False, 0, "root"),
    ("x" * 300, False, 20000, "longo"),
    ("id", False, 20000, "comando"),
])
def test_refusal_reasons(original, tty, uid, reason):
    assert G.decide(original, tty=tty, uid=uid) == G.Refuse(reason)


def test_long_command_counted_in_bytes():
    command = OK + "ã" * 120  # 360 caracteres, mais de 256 bytes
    assert G.decide(command, tty=False, uid=1) == G.Refuse("longo")
    surrogate = OK + "\udcff" * 200  # bytes inválidos vindos do ambiente
    assert G.decide(surrogate, tty=False, uid=1) == G.Refuse("longo")


class Exec:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[tuple] = []
        self.error = error

    def __call__(self, path, argv, env):
        self.calls.append((path, argv, env))
        if self.error:
            raise self.error
        raise SystemExit("execve não retorna")  # o processo seria substituído


def run(environ, execve, uid=20000, pw=PW):
    def getpwuid(n):
        if pw is None:
            raise KeyError(n)
        return pw
    err = io.StringIO()
    code = G.main(environ, execve, err, getpwuid, lambda: uid)
    return code, err.getvalue()


def test_main_executes_the_image_agent_with_a_rebuilt_environment():
    execve = Exec()
    environ = {"SSH_ORIGINAL_COMMAND": OK, "HOME": "/tmp/falso", "LD_PRELOAD": "/tmp/x.so",
               "PATH": "/tmp", "SSH_CONNECTION": "1 2 3 4", "LANG": "C.UTF-8",
               "MUTAGEN_DATA_DIRECTORY": "/tmp"}
    with pytest.raises(SystemExit, match="não retorna"):
        run(environ, execve)
    assert execve.calls == [("/usr/local/lib/tsm/mutagen-agent",
                             ["/usr/local/lib/tsm/mutagen-agent", "synchronizer",
                              "--log-level=info"],
                             {"HOME": PW.pw_dir, "USER": PW.pw_name, "LOGNAME": PW.pw_name,
                              "PATH": "/usr/bin:/bin"})]


@pytest.mark.parametrize("environ", [
    {}, {"SSH_ORIGINAL_COMMAND": "id"}, {"SSH_ORIGINAL_COMMAND": OK, "SSH_TTY": "/dev/pts/0"},
])
def test_main_refuses_without_executing(environ):
    execve = Exec()
    code, err = run(environ, execve)
    assert (code, err) == (1, "tsm-ssh-gate: comando não permitido\n")
    assert execve.calls == []


def test_main_refuses_root():
    execve = Exec()
    assert run({"SSH_ORIGINAL_COMMAND": OK}, execve, uid=0)[0] == 1
    assert execve.calls == []


@pytest.mark.parametrize(("error", "pw"), [(FileNotFoundError(2, "x"), PW),
                                           (PermissionError(13, "x"), PW), (None, None)])
def test_main_reports_unavailable_agent(error, pw):
    code, err = run({"SSH_ORIGINAL_COMMAND": OK}, Exec(error), pw=pw)
    assert (code, err) == (2, "tsm-ssh-gate: agente indisponível\n")


def test_script_header():
    assert GATE_PATH.read_text("utf-8").splitlines()[0] == "#!/usr/bin/python3 -I"


# ---------------------------------------------------------------- registro da recusa


def run_logged(environ, *, uid=20000, log_error=None):
    messages = []

    def log(message):
        messages.append(message)
        if log_error is not None:
            raise log_error

    err = io.StringIO()
    code = G.main(environ, Exec(), err, lambda n: PW, lambda: uid, log=log)
    return code, err.getvalue(), messages


@pytest.mark.parametrize(("environ", "uid", "message"), [
    ({}, 20000, "recusado motivo=shell comando=-"),
    ({"SSH_ORIGINAL_COMMAND": "id"}, 20000, 'recusado motivo=comando comando="id"'),
    ({"SSH_ORIGINAL_COMMAND": OK, "SSH_TTY": "/dev/pts/0"}, 20000,
     f'recusado motivo=tty comando="{OK[:64]}…"'),
    ({"SSH_ORIGINAL_COMMAND": OK}, 0, f'recusado motivo=root comando="{OK[:64]}…"'),
    ({"SSH_ORIGINAL_COMMAND": "x" * 300}, 20000,
     'recusado motivo=longo comando="' + "x" * 64 + '…"'),
    ({"SSH_ORIGINAL_COMMAND": 'a\nb "c" \\d\x1b'}, 20000,
     'recusado motivo=comando comando="a\\nb \\"c\\" \\\\d\\x1b"'),
    ({"SSH_ORIGINAL_COMMAND": "ação \udcff"}, 20000,
     'recusado motivo=comando comando="ação \\\\xff"'),
])
def test_refusal_is_logged_with_reason_and_escaped_command(environ, uid, message):
    code, err, messages = run_logged(environ, uid=uid)
    assert (code, err) == (1, "tsm-ssh-gate: comando não permitido\n")
    assert messages == [message]


def test_log_failure_does_not_change_the_refusal():
    code, err, messages = run_logged({"SSH_ORIGINAL_COMMAND": "id"},
                                     log_error=OSError("sem /dev/log"))
    assert (code, err) == (1, "tsm-ssh-gate: comando não permitido\n") and len(messages) == 1


def test_allowed_session_is_not_logged():
    messages = []
    with pytest.raises(SystemExit, match="não retorna"):
        G.main({"SSH_ORIGINAL_COMMAND": OK}, Exec(), io.StringIO(), lambda n: PW,
               lambda: 20000, log=messages.append)
    assert messages == []


def test_script_main_logs_through_syslog():
    source = GATE_PATH.read_text("utf-8")
    assert "log=syslog_refusal" in source and "syslog.LOG_AUTH" in source
