"""Ação seguinte nas falhas SSH e ``tsm status`` com a identidade ou o TLS recusados."""

from __future__ import annotations

import dataclasses
import io
import json

import pytest

from tests.transport_config import BindingSpec, transport_config
from tests.unit.fakes import FakeRunner, fail, ok
from tests.unit.test_cli import session_json
from tsm_client.adapters.mutagen import MutagenAdapter
from tsm_client.cli import EXIT_IDENTITY, EXIT_MUTAGEN, EXIT_OK, EXIT_REFUSED, run
from tsm_client.config import ManagerSettings
from tsm_client.service import TransportService
from tsm_client.ssherrors import HOST_KEY, KEY_REFUSED, NO_CONNECTION, classify_ssh, ssh_hint

# Textos medidos: mutagen sync create v0.18.1 com o ssh do Git for Windows (OpenSSH 10.2p1)
# contra o sshd do contêiner (OpenSSH 9.6p1).
PREFIX = ("Error: unable to connect to beta: unable to connect to endpoint: unable to dial "
          "agent endpoint: unable to handshake with agent process: unable to receive server "
          "magic number: EOF (error output: ")
DENIED = PREFIX + "tsm-d-000000000001@127.0.0.1: Permission denied (publickey).)"
CHANGED = PREFIX + (
    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n"
    "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n"
    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n"
    "Host key for tsm-demo-pca has changed and you have requested strict checking.\r\n"
    "Host key verification failed.)")
REFUSED = PREFIX + "ssh: connect to host 127.0.0.1 port 22923: Connection refused)"
TIMED_OUT = "ssh: connect to host 192.0.2.1 port 22: Connection timed out"
EXPIRED = "Your account has expired; please contact your system administrator."
UNRESOLVED = "ssh: Could not resolve hostname ts.invalid: Name or service not known"


@pytest.mark.parametrize(("text", "kind", "hint"), [
    (DENIED, KEY_REFUSED, "o servidor recusou a chave deste dispositivo: confira o estado "
                          "com 'tsm whoami'"),
    (EXPIRED, KEY_REFUSED, "o servidor recusou a chave deste dispositivo: confira o estado "
                           "com 'tsm whoami'"),
    (CHANGED, HOST_KEY, "a chave de host do servidor não é a recebida do Manager: atualize "
                        "com 'tsm bind --project demo'; se persistir, avise o administrador"),
    (REFUSED, NO_CONNECTION, "sem conexão SSH com 127.0.0.1:22923 (Connection refused): "
                             "confira a rede e rode 'tsm doctor'"),
    (TIMED_OUT, NO_CONNECTION, "sem conexão SSH com 192.0.2.1:22 (Connection timed out): "
                               "confira a rede e rode 'tsm doctor'"),
    (UNRESOLVED, NO_CONNECTION, "sem conexão SSH com ts.invalid (Name or service not known): "
                                "confira a rede e rode 'tsm doctor'"),
    ("No route to host", NO_CONNECTION, "sem conexão SSH com o servidor: confira a rede e "
                                        "rode 'tsm doctor'"),
])
def test_measured_ssh_failures_get_the_next_action(text, kind, hint):
    problem = classify_ssh(text, "demo")
    assert (problem.kind, problem.hint) == (kind, hint)


def test_unknown_or_empty_text_gets_no_action():
    assert ssh_hint("Error: unable to connect to daemon: connection timed out") is None
    assert ssh_hint("") is None and ssh_hint(None) is None
    assert "'tsm bind --project <projeto>'" in ssh_hint(CHANGED)


# ---------------------------------------------------------------- na CLI


@pytest.fixture
def env(tmp_path):
    work = tmp_path / "pcA" / "work"
    work.mkdir(parents=True)
    (work / "ts-project.json").write_text('{"project_id": "demo", "version": 1}',
                                          encoding="utf-8")
    cfg = transport_config(tmp_path, device_id="pca", data_directory="pcA/mutagen-data",
                           executable=tmp_path / "m.exe", bindings=[BindingSpec(
                               "demo-pca", "pcA/work", "pcA/cache", "server/ws/devA",
                               "server/shared")])
    runner = FakeRunner()
    state = {"sessions": [], "info": None}
    runner.on("sync", "list", respond=lambda argv: ok(json.dumps(state["sessions"]))(argv))

    class Collab:
        notices: list = []

        def status_info(self):
            return state["info"]

    def call(*args, collab: bool = False):
        c = cfg
        if collab:
            c = dataclasses.replace(cfg, state_directory=tmp_path / "state",
                                    manager=ManagerSettings("https://192.0.2.10", "s" * 36))
        out, err = io.StringIO(), io.StringIO()
        code = run(list(args), config=c, service_factory=lambda cc: TransportService(
            cc, MutagenAdapter(tmp_path / "m.exe", runner, sleep=lambda s: None)),
            collab_factory=lambda cc, s: Collab(), out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    return {"runner": runner, "state": state, "call": call}


def sessions_with(error):
    up = session_json("tsm-demo-pca-up", "demo-pca", "upload", "sync_U1",
                      status="connecting-beta")
    up["lastError"] = error
    return [up, session_json("tsm-demo-pca-down", "demo-pca", "download", "sync_D1")]


def test_status_shows_the_action_under_the_last_error(env):
    env["state"]["sessions"] = sessions_with(DENIED)
    code, out, _ = env["call"]("status")
    assert code == EXIT_OK
    assert "    ação: o servidor recusou a chave deste dispositivo: confira o estado com " \
           "'tsm whoami'" in out
    data = json.loads(env["call"]("status", "--json")[1])
    assert data["sessions"][0]["hint"].startswith("o servidor recusou a chave")
    assert data["sessions"][1]["hint"] is None


def test_status_without_a_recognized_error_has_no_action(env):
    env["state"]["sessions"] = sessions_with("Error: algo diferente")
    assert "ação:" not in env["call"]("status")[1]


def test_mutagen_failure_gets_the_action_after_the_message(env):
    env["runner"].on("sync", "create", respond=fail(REFUSED + "\n"))
    code, _, err = env["call"]("up")
    assert code == EXIT_MUTAGEN
    lines = err.splitlines()
    assert lines[0].startswith("tsm: erro do Mutagen")
    assert lines[-1] == ("tsm: sem conexão SSH com 127.0.0.1:22923 (Connection refused): "
                         "confira a rede e rode 'tsm doctor'")


# ---------------------------------------------------------------- tsm status do revogado

LOCAL = {"binding": "demo-pca", "initialized": True, "base_commit": "c" * 40,
         "base_revision": 3, "pending_publish": False, "markers": [], "local_changes": 1,
         "head": None}


@pytest.mark.parametrize(("problem", "code", "head", "message"), [
    ({"kind": "identity", "pending": False, "message": "dispositivo revogado"}, EXIT_IDENTITY,
     "identidade recusada", "tsm: dispositivo revogado"),
    ({"kind": "identity", "pending": True, "message": "aguardando aprovação"}, EXIT_IDENTITY,
     "identidade pendente", "tsm: aguardando aprovação"),
    ({"kind": "tls", "pending": False, "message": "certificado do Manager recusado"},
     EXIT_REFUSED, "TLS recusado", "tsm: recusado: certificado do Manager recusado"),
])
def test_refused_identity_still_lists_the_local_sessions(env, problem, code, head, message):
    env["state"]["sessions"] = sessions_with(DENIED)
    env["state"]["info"] = {**LOCAL, "manager_error": problem}
    got, out, err = env["call"]("status", collab=True)
    assert got == code
    assert "tsm-demo-pca-up" in out and "tsm-demo-pca-down" in out
    assert f"vínculo demo-pca: base r3 ({'c' * 12}), Manager em {head}" in out
    assert "mudanças locais: 1" in out
    assert err.splitlines()[-1] == message
    got, out, _ = env["call"]("status", "--json", collab=True)
    data = json.loads(out)
    assert got == code and data["binding"]["manager_error"] == problem
    assert [s["name"] for s in data["sessions"]] == ["tsm-demo-pca-up", "tsm-demo-pca-down"]


def test_manager_unreachable_keeps_code_zero(env):
    env["state"]["info"] = dict(LOCAL)
    code, out, err = env["call"]("status", collab=True)
    assert code == EXIT_OK and "Manager em Manager inacessível" in out and err == ""
