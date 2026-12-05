"""Invólucro do host para os comandos do Manager (``deploy/server/tsm-server-cli``).

O argv de cada comando é conferido sem Docker: usuário e forma de execução (``docker exec``
no contêiner em execução ou contêiner de uma vez), ``--config`` fixo aceito pelo parser real
do ``tsm-manager``, capacidades da mesma fonte da unit e as recusas.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import shlex
import subprocess
import sys

import pytest

from tests.conftest import REPO_ROOT
from tests.unit.test_server_entrypoint import E as ENTRYPOINT
from tsm_manager.cli import build_parser

CLI_PATH = REPO_ROOT / "deploy" / "server" / "tsm-server-cli"


def _load():
    loader = importlib.machinery.SourceFileLoader("tsm_server_cli", str(CLI_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


C = _load()
CAPS = "--cap-add CHOWN --cap-add SETUID"
ENV = f"# x\nTSM_IMAGE=tsm-server:0.3.0-0123456789ab\nTSM_PREVIOUS_IMAGE=\nTSM_BIND=127.0.0.1\n" \
      f"TSM_CAP_ARGS={CAPS}\n"


def manager_args(argv: list[str], start: int):
    """O que o ``tsm-manager`` da imagem receberia, conferido pelo parser real."""
    return build_parser().parse_args(argv[start:])


def test_paths_match_the_image():
    assert C.MANAGER_BIN == ENTRYPOINT.MANAGER_BIN
    assert C.CONFIG == ENTRYPOINT.CONFIG_PATH
    assert C.CONTAINER == "tsm-server"


@pytest.mark.parametrize("args", [
    ["invites", "list"], ["requests", "approve", "d1", "--fingerprint", "SHA256:x"],
    ["users", "list"], ["devices", "revoke", "d1"],
    ["bootstrap-admin", "--project", "vm-check", "--json"],
    ["verify"], ["reconcile"], ["recover"],
])
def test_manager_commands_run_as_tsm_manager_in_the_running_container(args):
    plan = C.build(args, is_running=True, env_text=ENV)
    assert len(plan.steps) == 1 and plan.cleanup is None
    argv = plan.steps[0]
    assert argv[:7] == [C.DOCKER, "exec", "-i", "-u", "tsm-manager", "tsm-server",
                        C.MANAGER_BIN]
    parsed = manager_args(argv, 7)
    assert parsed.config == C.CONFIG


@pytest.mark.parametrize("args", [["backup", "--keep", "7"], ["tls", "status"],
                                  ["tls", "renew", "--ip", "192.0.2.10"]])
def test_root_commands(args):
    [argv] = C.build(args, is_running=True, env_text=ENV).steps
    assert argv[:6] == [C.DOCKER, "exec", "-i", "-u", "root", "tsm-server"]
    assert manager_args(argv, 7).config == C.CONFIG


def test_tls_init_runs_once_without_network_with_the_same_capabilities():
    [argv] = C.build(["tls", "init", "--ip", "192.0.2.10", "--ip", "127.0.0.1"],
                     is_running=False, env_text=ENV).steps
    image = "tsm-server:0.3.0-0123456789ab"
    i = argv.index(image)
    assert argv[:i + 1] == [C.DOCKER, "run", "--rm", "-i", "--pull", "never", "--network",
                            "none", "--cap-drop", "ALL", *shlex.split(CAPS), "-v",
                            "/srv/tsm:/srv/ts", "--entrypoint", C.MANAGER_BIN, image]
    parsed = manager_args(argv, i + 1)
    assert parsed.config == C.CONFIG and parsed.ip == ["192.0.2.10", "127.0.0.1"]


def test_restore_mounts_the_archive_read_only():
    [argv] = C.build(["restore", "/home/ubuntu/bk/../bk/tsm-backup-x.tar", "--check"],
                     is_running=False, env_text=ENV).steps
    volumes = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert volumes == ["/srv/tsm:/srv/ts", "/home/ubuntu/bk:/restore:ro"]
    image = "tsm-server:0.3.0-0123456789ab"
    parsed = manager_args(argv, argv.index(image) + 1)
    assert parsed.command == "restore" and parsed.check
    assert argv[argv.index(image) + 2] == "/restore/tsm-backup-x.tar"


@pytest.mark.parametrize("source", [["--from", "/var/tmp/r1"], ["--from=/var/tmp/r1/"]])
def test_init_project_copies_the_host_directory_into_the_container(source):
    plan = C.build(["init-project", "--project", "vm-check", *source], is_running=True,
                   env_text=ENV)
    copy, chmod, command = plan.steps
    inside = copy[3].split(":", 1)[1]
    assert inside.startswith("/tmp/tsm-init-")
    assert copy == [C.DOCKER, "cp", "/var/tmp/r1/.", f"tsm-server:{inside}"]
    assert chmod == [C.DOCKER, "exec", "-u", "root", "tsm-server", "chmod", "-R", "a+rX",
                     inside]
    assert command[:5] == [C.DOCKER, "exec", "-i", "-u", "tsm-manager"]
    parsed = manager_args(command, 7)
    assert (parsed.project, parsed.source, parsed.config) == ("vm-check", inside, C.CONFIG)
    assert plan.cleanup == [C.DOCKER, "exec", "-u", "root", "tsm-server", "rm", "-rf", inside]


@pytest.mark.parametrize("args, running, env, code, message", [
    ([], True, ENV, 2, "uso:"),
    (["--help"], True, ENV, 2, "uso:"),
    (["serve"], True, ENV, 2, "entrypoint"),
    (["migrate"], True, ENV, 2, "entrypoint"),
    (["verify", "--config", "/x"], True, ENV, 2, "--config é fixo"),
    (["verify", "--config=/x"], True, ENV, 2, "--config é fixo"),
    (["apagar-tudo"], True, ENV, 2, "desconhecido"),
    (["tls"], True, ENV, 2, "init, renew ou status"),
    (["verify"], False, ENV, 2, "systemctl start tsm-server"),
    (["tls", "init", "--ip", "1.2.3.4"], True, ENV, 3, "exige o serviço parado"),
    (["restore", "/x.tar"], True, ENV, 3, "exige o serviço parado"),
    (["tls", "init", "--ip", "1.2.3.4"], False, None, 2, "/etc/default/tsm-server ausente"),
    (["tls", "init", "--ip", "1.2.3.4"], False, "TSM_IMAGE=\n", 2, "TSM_IMAGE vazio"),
    (["restore"], False, ENV, 2, "informe o arquivo"),
    (["restore", "/srv/tsm/backups/x.tar"], False, ENV, 2, "dentro de /srv/tsm"),
    (["init-project", "--project", "p"], True, ENV, 2, "informe --from"),
])
def test_refusals(args, running, env, code, message):
    with pytest.raises(C.UsageError) as exc:
        C.build(args, is_running=running, env_text=env)
    assert exc.value.code == code and message in str(exc.value)


def test_main_passes_the_exit_code(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(C.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(C, "running", lambda: True)
    monkeypatch.setattr(C, "read_env_file", lambda: ENV)

    def fake_run(argv, check=False):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 5 if argv[1] == "exec" else 0)

    monkeypatch.setattr(C.subprocess, "run", fake_run)
    assert C.main(["verify"]) == 5
    assert calls[0][-2:] == ["--config", C.CONFIG]
    calls.clear()
    assert C.main(["init-project", "--project", "p", "--from", "/r1"]) == 5
    assert [c[1] for c in calls] == ["cp", "exec", "exec"]  # chmod falhou; limpeza roda
    assert calls[-1][-3:-1] == ["rm", "-rf"]
    assert C.main(["serve"]) == 2
    assert "entrypoint" in capsys.readouterr().err
    monkeypatch.setattr(C.os, "geteuid", lambda: 1000, raising=False)
    assert C.main(["verify"]) == 2
    assert "root" in capsys.readouterr().err


def test_running_and_env_file(monkeypatch, tmp_path):
    seen = []

    def fake_run(argv, capture_output, text, check):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "true\n", "")

    monkeypatch.setattr(C.subprocess, "run", fake_run)
    assert C.running() is True
    assert seen[0][:3] == [C.DOCKER, "container", "inspect"]
    monkeypatch.setattr(C, "ENV_FILE", str(tmp_path / "nao"))
    assert C.read_env_file() is None
    (tmp_path / "env").write_text(ENV, encoding="utf-8")
    monkeypatch.setattr(C, "ENV_FILE", str(tmp_path / "env"))
    assert C.read_env(C.read_env_file())["TSM_CAP_ARGS"] == CAPS
