"""Recusa de TLS no Client: certificado ou handshake recusados saem com 3, sem apagar a sessão."""

from __future__ import annotations

import ssl
import urllib.error

import pytest

from tests.unit.client_fakes import DEVICE_ID, USER_ID, challenge_body, fingerprint
from tests.unit.test_cli_identity import Cli
from tsm_client.adapters.manager import (
    ManagerClient,
    ManagerTlsRefused,
    ManagerUnavailable,
    ca_description,
    tls_refusal,
)
from tsm_client.cli import EXIT_REFUSED, EXIT_UNAVAILABLE
from tsm_client.errors import RefusedError
from tsm_client.home import Home

URL = "https://127.0.0.1:8443"


def verify_error(message: str = "IP address mismatch") -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] {message}")
    exc.verify_message = message
    exc.reason = "CERTIFICATE_VERIFY_FAILED"
    return exc


def handshake_error() -> ssl.SSLError:
    exc = ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")
    exc.reason = "WRONG_VERSION_NUMBER"
    return exc


def client(fail: Exception, ca_file=None) -> ManagerClient:
    def transport(*_a):
        raise fail

    return ManagerClient(URL, transport=transport, ca_file=ca_file)


def test_certificate_refusal_names_the_reason_and_the_ca(test_certs):
    with pytest.raises(ManagerTlsRefused) as exc:
        client(urllib.error.URLError(verify_error("certificate has expired")),
               test_certs.ca_cert).health()
    text = str(exc.value)
    assert "certificado do Manager em https://127.0.0.1:8443 recusado: certificate has " \
           "expired" in text
    assert f"{test_certs.ca_cert}, {test_certs.ca_fingerprint}" in text
    assert "tsm-manager tls status" in text
    assert isinstance(exc.value, RefusedError) and not isinstance(exc.value, ManagerUnavailable)


def test_certificate_refusal_without_ca_file_suggests_it():
    with pytest.raises(ManagerTlsRefused, match="CAs do sistema.*--ca-file"):
        client(verify_error()).health()


def test_handshake_failure_is_a_refusal():
    for fail in (handshake_error(), urllib.error.URLError(handshake_error())):
        with pytest.raises(ManagerTlsRefused, match="não completou o TLS \\(WRONG_VERSION"):
            client(fail).health()


def test_network_failures_stay_unavailable():
    for fail in (urllib.error.URLError(ConnectionRefusedError("x")), TimeoutError("t")):
        with pytest.raises(ManagerUnavailable):
            client(fail).health()


def test_ca_description(tmp_path, test_certs):
    assert ca_description(None) == "CAs do sistema"
    assert ca_description(tmp_path / "x.crt") == f"{tmp_path / 'x.crt'} (ilegível)"
    assert ca_description(test_certs.ca_cert).endswith(test_certs.ca_fingerprint)
    refusal = tls_refusal(URL, ssl.SSLCertVerificationError(1, "sem detalhe"), None)
    assert "recusado: sem detalhe" in str(refusal)


@pytest.fixture
def cli(tmp_path) -> Cli:
    return Cli(tmp_path)


def test_enroll_text_shows_the_ca_fingerprint(cli, test_certs):
    ca = cli.tmp / "ca.crt"
    ca.write_bytes(test_certs.ca_cert.read_bytes())
    cli.t.on("POST", "/auth/challenge", 200, challenge_body("register"))
    cli.t.on("POST", "/auth/register", 201, {
        "user_id": USER_ID, "device_id": DEVICE_ID, "fingerprint": fingerprint(1),
        "status": "pending", "project_id": "demo"})
    code, out, _ = cli("enroll", "--manager", "https://ts.example.net", "--invite",
                       "tsm-inv-" + "c" * 26, "--name", "Dev", "--ca-file", str(ca))
    assert code == 0
    assert f"CA do Manager: {test_certs.ca_fingerprint} (confira com o administrador)\n" in out


def test_cli_exit_codes(cli):
    cli.logged()
    cli.t.routes.clear()
    cli.t.fail = urllib.error.URLError(verify_error())
    code, _, err = cli("whoami")
    assert code == EXIT_REFUSED and "tsm: recusado: certificado do Manager" in err
    cli.t.fail = handshake_error()
    code, _, err = cli("whoami")
    assert code == EXIT_REFUSED and "não completou o TLS" in err
    cli.t.fail = ConnectionRefusedError("x")
    assert cli("whoami")[0] == EXIT_UNAVAILABLE


def test_logout_with_tls_refused_keeps_the_local_token(cli):
    cli.logged()
    cli.t.on("GET", "/me", 200, {"server_id": "x"})
    cli("whoami")
    session = Home(cli.home).session_file
    if not session.exists():
        pytest.fail("whoami não deixou sessão em cache")
    cli.t.fail = urllib.error.URLError(verify_error())
    code, _, err = cli("logout")
    assert code == EXIT_REFUSED and session.exists()
