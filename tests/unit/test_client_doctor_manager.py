"""tsm doctor com o Manager: URL, CA, handshake TLS (versão, nomes, validade) e /health."""

from __future__ import annotations

import io
import socket
import ssl
import threading
import time

import pytest

from tests.unit.client_fakes import ScriptedTransport
from tests.unit.test_cli_identity import Cli
from tsm_client.adapters.manager import ManagerClient
from tsm_client.cli import EXIT_MUTAGEN, EXIT_OK, run
from tsm_client.manager_check import TlsPeer, manager_lines, probe_tls
from tsm_client.service import DoctorReport

DAY = 86_400
NOT_AFTER = "Mar  3 14:41:25 2029 GMT"
NOW = ssl.cert_time_to_seconds(NOT_AFTER) - 100 * DAY


def ok_probe(url, ca_file):
    return TlsPeer("TLSv1.3", ("127.0.0.1",), NOT_AFTER)


def health(status: int = 200) -> ManagerClient:
    return ManagerClient("https://127.0.0.1:8443",
                         transport=ScriptedTransport().on("GET", "/health", status, {}))


def test_http_url_has_no_tls_lines():
    client = ManagerClient("http://127.0.0.1:8740",
                           transport=ScriptedTransport().on("GET", "/health", 200, {}))
    assert manager_lines("http://127.0.0.1:8740", None, client) == [
        ("manager", "http://127.0.0.1:8740", True), ("health", "ok", True)]


def test_https_with_valid_certificate(test_certs):
    lines = manager_lines("https://127.0.0.1:8443", test_certs.ca_cert, health(),
                          probe=ok_probe, now=lambda: NOW)
    assert lines == [
        ("manager", "https://127.0.0.1:8443", True),
        ("ca", f"{test_certs.ca_cert}, {test_certs.ca_fingerprint}", True),
        ("tls", f"TLSv1.3, 127.0.0.1, válido até {NOT_AFTER} (100 dia(s))", True),
        ("health", "ok", True)]


def test_certificate_close_to_expiry_is_a_warning():
    lines = manager_lines("https://127.0.0.1:8443", None, health(), probe=ok_probe,
                          now=lambda: NOW + 80 * DAY)
    tls = dict((k, (v, ok)) for k, v, ok in lines)["tls"]
    assert tls[1] is True and "(20 dia(s)); vence em breve" in tls[0]
    assert "tsm-manager tls renew" in tls[0]


@pytest.mark.parametrize("fail, fragment", [
    (ssl.SSLCertVerificationError(1, "x"), "certificado do Manager em https://127.0.0.1:8443"),
    (ssl.SSLError(1, "y"), "não completou o TLS"),
    (ConnectionRefusedError(10061, "recusada"), "sem conexão com o Manager"),
])
def test_tls_failures(fail, fragment):
    def probe(url, ca_file):
        raise fail

    lines = manager_lines("https://127.0.0.1:8443", None, health(), probe=probe)
    label, value, ok = lines[2]
    assert label == "tls" and not ok and fragment in value


def test_unreadable_validity_and_sans():
    def probe(url, ca_file):
        return TlsPeer("TLSv1.2", (), "nunca")

    label, value, ok = manager_lines("https://h:1", None, health(), probe=probe)[2]
    assert not ok and "validade ilegível" in value


def test_health_failures():
    failing = ScriptedTransport()
    failing.fail = ConnectionRefusedError("x")
    client = ManagerClient("http://127.0.0.1:1", transport=failing)
    assert manager_lines("http://127.0.0.1:1", None, client)[-1][2] is False
    lines = manager_lines("https://127.0.0.1:8443", None, health(503), probe=ok_probe,
                          now=lambda: NOW)
    assert lines[-1] == ("health", "HTTP 503", False)


def test_real_probe_against_a_local_tls_server(test_certs):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(test_certs.cert, test_certs.key)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def accept():
        for _ in range(2):
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with server.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        peer = probe_tls(f"https://127.0.0.1:{port}", test_certs.ca_cert)
        assert peer.version in ("TLSv1.2", "TLSv1.3") and peer.names == ("127.0.0.1",)
        assert ssl.cert_time_to_seconds(peer.not_after) > time.time()
        with pytest.raises(ssl.SSLCertVerificationError):
            probe_tls(f"https://127.0.0.1:{port}", None)  # CAs do sistema: recusa
    finally:
        listener.close()
        thread.join(5)


class DoctorSvc:
    def doctor(self) -> DoctorReport:
        r = DoctorReport()
        r.add("mutagen", "ok")
        return r


def doctor(cli: Cli, probe) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    toolkit = cli.toolkit()
    toolkit.tls_probe = probe
    code = run(["--home", str(cli.home), "doctor"], toolkit=toolkit,
               service_factory=lambda cfg: DoctorSvc(), collab_factory=cli.collab,
               environ={}, out=out, err=err)
    return code, out.getvalue()


def test_cli_doctor_includes_the_manager(tmp_path):
    cli = Cli(tmp_path)
    cli.enroll()
    cli.t.on("GET", "/health", 200, {})
    code, out = doctor(cli, ok_probe)
    assert code == EXIT_OK
    assert "ok  manager: http://127.0.0.1:8740\nok  health: ok\n" in out
    cli.t.routes.clear()
    cli.t.on("GET", "/health", 500, {})
    code, out = doctor(cli, ok_probe)
    assert code == EXIT_MUTAGEN and "ERRO health: HTTP 500" in out


def ssh_doctor(cli: Cli, ssh_result) -> tuple[int, str, list]:
    from tsm_client.ssh_check import SshResult

    calls: list = []

    def ssh_run(argv, env):
        calls.append((list(argv), env.get("HOME")))
        return SshResult(*ssh_result)

    out = io.StringIO()
    toolkit = cli.toolkit()
    toolkit.tls_probe = ok_probe
    toolkit.ssh_run = ssh_run
    code = run(["--home", str(cli.home), "doctor"], toolkit=toolkit,
               service_factory=lambda cfg: DoctorSvc(), collab_factory=cli.collab,
               environ={}, out=out, err=io.StringIO())
    return code, out.getvalue(), calls


def test_cli_doctor_checks_the_ssh_port_and_the_host_key(tmp_path):
    from tests.unit.test_cli_identity import conn_data
    from tests.unit.test_client_sshconfig import B1
    from tests.unit.client_fakes import fake_key

    cli = Cli(tmp_path).logged()
    cli.t.on("GET", "/connection/config", 200, conn_data(port=2222))
    assert cli("bind", "--project", "demo", "--local", str(tmp_path / "w"))[0] == EXIT_OK
    cli.t.on("GET", "/health", 200, {})
    code, out, calls = ssh_doctor(cli, (255, "x@ts.example.net: Permission denied "
                                             "(publickey).\n"))
    assert code == EXIT_OK, out
    assert f"ok  ssh {B1}: porta ts.example.net:2222 aberta, chave de host confere" in out
    assert f"ok  chave de host {B1}: igual à do Manager (1 chave(s))" in out
    assert calls[0][0][-2:] == [f"tsm-{B1}", "true"]
    assert calls[0][1] == str(cli.home / "ssh")
    cli.t.routes[("GET", "/connection/config")].clear()
    cli.t.on("GET", "/connection/config", 200, conn_data(port=2222, keys=[fake_key(951)]))
    code, out, _ = ssh_doctor(cli, (255, "ssh: connect to host ts.example.net port 2222: "
                                         "Connection refused\n"))
    assert code == EXIT_MUTAGEN
    assert f"ERRO ssh {B1}: sem conexão SSH com ts.example.net:2222 (Connection refused)" in out
    assert f"ERRO chave de host {B1}: o Manager anuncia outro endereço ou outra chave" in out


def test_manager_report_needs_an_enrolled_home(tmp_path):
    from tsm_client.cli import _manager_report
    from tsm_client.enroll import Toolkit
    from tsm_client.home import Home

    assert _manager_report(Home(tmp_path / "vazio"), Toolkit(transport=ScriptedTransport())) == []
