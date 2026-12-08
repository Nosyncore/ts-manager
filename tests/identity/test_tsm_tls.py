"""O ``tsm`` com o Manager por HTTPS e CA privada (``tsm-manager tls init``), como processo.

Cadastro com ``--ca-file`` (cópia no ``<home>`` e fingerprint na saída), aprovação, vínculo,
publicação e ``doctor`` por ``https://127.0.0.1``. Recusas com código 3 e nada enviado: outro
Manager com outra CA na mesma URL com a sessão em cache (o token não sai do PC), certificado
vencido, certificado para outro IP e ``https://`` numa porta sem TLS. Troca da URL do Manager
(``tsm manager set-url``) para outro nome do mesmo certificado, com o vínculo mantido.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.identity.conftest import Pc
from tests.manager.conftest import DEMO
from tests.manager.server import Server
from tsm_client.cli import EXIT_REFUSED, EXIT_UNAVAILABLE, run
from tsm_client.enroll import Toolkit
from tsm_client.home import Home
from tsm_manager.config import default_openssl

pytestmark = pytest.mark.integration
SPELLS = "data/scripts/spells.lua"


class TlsPc(Pc):
    """PC com o transporte HTTPS real (a CA vem do ``config.json``)."""

    @property
    def url(self) -> str:
        return self.srv.url

    def tsm(self, *args: str, expect: int | None = 0) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = run(["--home", str(self.home), *args], toolkit=Toolkit(), out=out, err=err)
        if expect is not None:
            assert code == expect, (f"tsm {' '.join(args)} -> {code}\n{out.getvalue()}"
                                    f"{err.getvalue()}")
        return code, out.getvalue(), err.getvalue()


def tls_server(tmp: Path, *, port: int | None = None, ip: str = "127.0.0.1") -> Server:
    srv = Server(tmp, tls=True, port=port)
    srv.cli("migrate")
    srv.cli("init-project", "--project", "demo", "--from", str(DEMO))
    srv.cli("tls", "init", "--ip", ip)
    return srv


def openssl(*args: str) -> str:
    return subprocess.run([default_openssl(), *args], capture_output=True, text=True,
                          check=True).stdout


def ca_fingerprint(path: Path) -> str:
    return "SHA256:" + openssl("x509", "-in", str(path), "-noout", "-fingerprint",
                               "-sha256").strip().split("=", 1)[1]


def expired_certificate(srv: Server) -> None:
    """Certificado do servidor vencido, com a mesma chave e a mesma CA."""
    d = srv.tls_dir
    csr = srv.tmp / "expired.csr"
    ext = srv.tmp / "expired.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
                   "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n",
                   encoding="ascii")
    openssl("req", "-new", "-key", str(d / "server.key"), "-subj", "/CN=127.0.0.1",
            "-out", str(csr))
    openssl("x509", "-req", "-in", str(csr), "-CA", str(d / "ca.crt"), "-CAkey",
            str(d / "ca" / "ca.key"), "-sha256", "-not_before", "20200101000000Z",
            "-not_after", "20200102000000Z", "-extfile", str(ext),
            "-out", str(d / "server.crt"))


@pytest.fixture
def world(tmp_path):
    srv = tls_server(tmp_path / "a")
    srv.start()
    received = tmp_path / "recebido" / "ca.crt"  # o arquivo que o administrador entregou
    received.parent.mkdir()
    shutil.copyfile(srv.ca_file, received)
    pc = TlsPc(tmp_path / "pc", 1, srv)
    boot = json.loads(srv.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = pc.json("enroll", "--manager", srv.url, "--invite", boot["code"], "--name",
                  "Admin", "--ca-file", str(received))
    srv.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    received.unlink()  # o tsm usa a cópia do <home>
    try:
        yield srv, pc, res
    finally:
        pc.tsm("teardown", "--stop-daemon", expect=None)
        srv.stop()


def test_enroll_bind_publish_and_doctor_over_https(world):
    srv, pc, res = world
    expected = ca_fingerprint(srv.ca_file)
    assert res["ca_fingerprint"] == expected
    home = Home(pc.home)
    assert json.loads(home.config_path.read_text("utf-8"))["manager"]["ca_file"] == \
        str(home.ca_file)
    assert pc.json("whoami")["device"]["status"] == "active"

    bound = pc.json("bind", "--project", "demo", "--local", str(pc.work))
    assert bound["transport"] == "local" and (pc.work / SPELLS).is_file()
    (pc.work / SPELLS).write_bytes((pc.work / SPELLS).read_bytes() + b"\n-- por https\n")
    assert "publicado: r2" in pc.tsm("publish", "--all", "-m", "por https")[1]

    code, report, _ = pc.tsm("doctor", expect=None)
    assert f"ok  manager: {srv.url}\n" in report
    assert f"ok  ca: {home.ca_file}, {expected}\n" in report
    assert "ok  tls: TLSv1.3, 127.0.0.1, válido até" in report and "ok  health: ok" in report


def test_other_ca_on_the_same_url_never_receives_the_token(world, tmp_path):
    srv, pc, _ = world
    pc.json("whoami")
    home = Home(pc.home)
    token = json.loads(home.session_file.read_text("utf-8"))["token"]
    srv.stop()
    other = tls_server(tmp_path / "b", port=srv.port)
    other.start()
    try:
        code, _, err = pc.tsm("whoami", expect=None)
        assert code == EXIT_REFUSED and "certificado do Manager" in err
        assert "unable to get local issuer certificate" in err and str(home.ca_file) in err
        assert other.rows("SELECT id FROM auth_challenges") == []
        assert other.rows("SELECT id FROM sessions") == []
        assert other.audit("auth_refused") == []
        assert json.loads(home.session_file.read_text("utf-8"))["token"] == token
    finally:
        other.stop()
    srv.start()
    assert pc.json("whoami")["device"]["status"] == "active"
    assert json.loads(home.session_file.read_text("utf-8"))["token"] == token


def test_expired_and_other_ip_certificates_are_refused(world):
    srv, pc, _ = world
    pc.json("whoami")
    expired_certificate(srv)
    srv.restart()
    code, _, err = pc.tsm("whoami", expect=None)
    assert code == EXIT_REFUSED and "certificate has expired" in err

    srv.cli("tls", "renew", "--ip", "127.0.0.2")
    srv.restart()
    code, _, err = pc.tsm("whoami", expect=None)
    assert code == EXIT_REFUSED and "IP address mismatch" in err

    srv.cli("tls", "renew", "--ip", "127.0.0.1")
    srv.restart()
    assert pc.json("whoami")["device"]["status"] == "active"
    code, report, _ = pc.tsm("doctor", expect=None)
    assert "ok  tls:" in report


def test_https_to_a_port_without_tls(tmp_path):
    plain = Server(tmp_path / "plain")
    plain.cli("migrate")
    plain.cli("init-project", "--project", "demo", "--from", str(DEMO))
    plain.start()
    try:
        pc = TlsPc(tmp_path / "pc", 2, plain)
        code, _, err = pc.tsm("enroll", "--manager", f"https://127.0.0.1:{plain.port}",
                              "--invite", "tsm-inv-" + "a" * 26, "--name", "X", expect=None)
        assert code == EXIT_REFUSED and "não completou o TLS" in err
        assert plain.rows("SELECT id FROM auth_challenges") == []
    finally:
        plain.stop()


def test_doctor_without_tls_has_no_tls_line(tmp_path):
    plain = Server(tmp_path / "plain")
    plain.cli("migrate")
    plain.cli("init-project", "--project", "demo", "--from", str(DEMO))
    plain.start()
    try:
        pc = TlsPc(tmp_path / "pc", 3, plain)
        boot = json.loads(plain.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
        pc.tsm("enroll", "--manager", plain.url, "--invite", boot["code"], "--name", "A")
        _, report, _ = pc.tsm("doctor", expect=None)
        assert f"ok  manager: {plain.url}\n" in report
        assert "tls:" not in report and "ok  health: ok" in report
    finally:
        plain.stop()


def test_manager_url_change_keeps_the_device_and_the_binding(tmp_path):
    srv = Server(tmp_path / "a", tls=True)
    srv.cli("migrate")
    srv.cli("init-project", "--project", "demo", "--from", str(DEMO))
    srv.cli("tls", "init", "--ip", "127.0.0.1", "--dns", "localhost")
    srv.start()
    pc = TlsPc(tmp_path / "pc", 4, srv)
    try:
        boot = json.loads(srv.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
        res = pc.json("enroll", "--manager", srv.url, "--invite", boot["code"], "--name",
                      "Admin", "--ca-file", str(srv.ca_file))
        srv.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
        bound = pc.json("bind", "--project", "demo", "--local", str(pc.work))
        home = Home(pc.home)
        config = home.config_path.read_bytes()

        code, _, err = pc.tsm("manager", "set-url", f"https://127.0.0.2:{srv.port}",
                              expect=None)
        assert code == EXIT_UNAVAILABLE, err
        assert home.config_path.read_bytes() == config

        new = f"https://localhost:{srv.port}"
        info = pc.json("manager", "set-url", new)
        assert info["changed"] and info["old_url"] == srv.url and info["url"] == new
        assert info["server_id"] == res["server_id"]
        assert [b["binding"] for b in info["bindings"]] == [bound["binding"]]
        saved = json.loads(home.config_path.read_text("utf-8"))
        assert saved["manager"]["url"] == new and saved["manager"]["ca_file"] == \
            str(home.ca_file)
        assert [b["id"] for b in saved["bindings"]] == [bound["binding"]]

        (pc.work / SPELLS).write_bytes((pc.work / SPELLS).read_bytes() + b"\n-- URL nova\n")
        assert "publicado: r2" in pc.tsm("publish", "--all", "-m", "pela URL nova")[1]
        assert pc.json("whoami")["manager"] == new
        code, report, _ = pc.tsm("doctor", expect=None)
        assert f"ok  manager: {new}\n" in report and "ok  health: ok" in report
    finally:
        pc.tsm("teardown", "--stop-daemon", expect=None)
        srv.stop()
