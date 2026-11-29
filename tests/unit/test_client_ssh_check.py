"""``tsm doctor``: sonda SSH sem autenticação e chave de host comparada com o Manager."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.client_fakes import DEVICE_ID, SERVER_ID, fake_key
from tests.unit.test_client_sshconfig import B1, data
from tsm_client.adapters.manager import ManagerTlsRefused, ManagerUnavailable
from tsm_client.login import IdentityPending, IdentityRefused
from tsm_client.ssh_check import (
    SshResult,
    host_key_line,
    probe_argv,
    probe_env,
    probe_line,
)
from tsm_client.sshconfig import parse_connection

SSH = Path("C:/Program Files/Git/usr/bin/ssh.exe")
SSH_HOME = Path("C:/home/ssh")


def conn(**over):
    return parse_connection(data(**over), server_id=SERVER_ID, device_id=DEVICE_ID,
                            project_id="demo")


class Recorder:
    def __init__(self, result: SshResult) -> None:
        self.result = result
        self.calls: list = []

    def __call__(self, argv, env):
        self.calls.append((list(argv), dict(env)))
        return self.result


def test_probe_uses_the_managed_home_and_no_authentication():
    c = conn()
    assert probe_argv(SSH, c) == [
        str(SSH), "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
        "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=10", f"tsm-{B1}", "true"]
    env = probe_env(SSH_HOME, {"PATH": "x", "HOME": "C:/Users/eu", "SSH_AUTH_SOCK": "s",
                               "MUTAGEN_DATA_DIRECTORY": "m"})
    assert env == {"PATH": "x", "HOME": str(SSH_HOME)}


def test_permission_denied_means_port_open_and_host_key_ok():
    run = Recorder(SshResult(255, "tsm-d-0123456789ab@ts.example.net: Permission denied "
                                  "(publickey).\r\n"))
    line = probe_line(conn(port=2222), SSH, SSH_HOME, run, {"PATH": "x"})
    assert line == (f"ssh {B1}", "porta ts.example.net:2222 aberta, chave de host confere", True)
    assert run.calls[0][1]["HOME"] == str(SSH_HOME)


@pytest.mark.parametrize(("stderr", "expected"), [
    ("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\r\nHost key verification failed.\r\n",
     "a chave de host do servidor não é a recebida do Manager: atualize com 'tsm bind "
     "--project demo'; se persistir, avise o administrador"),
    ("ssh: connect to host ts.example.net port 22: Connection refused\r\n",
     "sem conexão SSH com ts.example.net:22 (Connection refused): confira a rede e rode "
     "'tsm doctor'"),
    ("kex_exchange_identification: read: Connection reset by peer\r\n",
     "ts.example.net:22: kex_exchange_identification: read: Connection reset by peer"),
    ("", "ts.example.net:22: sem saída"),
])
def test_other_outcomes_are_errors_with_the_action(stderr, expected):
    line = probe_line(conn(), SSH, SSH_HOME, Recorder(SshResult(255, stderr)))
    assert line == (f"ssh {B1}", expected, False)


def test_exit_zero_is_not_expected_and_is_an_error():
    # sem autenticação, o servidor nunca deveria aceitar a sessão
    assert probe_line(conn(), SSH, SSH_HOME, Recorder(SshResult(0, "")))[2] is False


def test_host_key_matches_the_manager():
    c = conn()
    assert host_key_line(c, lambda p: data(), server_id=SERVER_ID, device_id=DEVICE_ID) == \
        (f"chave de host {B1}", "igual à do Manager (1 chave(s))", True)


@pytest.mark.parametrize("over", [{"keys": [fake_key(901)]}, {"port": 2222},
                                  {"host": "203.0.113.9"}])
def test_host_key_or_address_changed_on_the_manager(over):
    label, text, ok = host_key_line(conn(), lambda p: data(**over), server_id=SERVER_ID,
                                    device_id=DEVICE_ID)
    assert not ok and "o Manager anuncia outro endereço ou outra chave" in text
    assert text.endswith("rode 'tsm bind --project demo'")


@pytest.mark.parametrize(("exc", "suffix"), [
    (IdentityRefused("dispositivo revogado"), "dispositivo revogado; confira com 'tsm whoami'"),
    (IdentityPending("aguardando aprovação"), "aguardando aprovação; confira com 'tsm whoami'"),
    (ManagerUnavailable("Manager inacessível em https://x: timed out"),
     "Manager inacessível em https://x: timed out"),
    (ManagerTlsRefused("certificado recusado"), "certificado recusado"),
])
def test_host_key_line_reports_the_manager_refusal(exc, suffix):
    def fetch(_project):
        raise exc

    assert host_key_line(conn(), fetch, server_id=SERVER_ID, device_id=DEVICE_ID) == \
        (f"chave de host {B1}", suffix, False)


def test_invalid_connection_body_is_an_error():
    label, text, ok = host_key_line(conn(), lambda p: {"x": 1}, server_id=SERVER_ID,
                                    device_id=DEVICE_ID)
    assert not ok and text
