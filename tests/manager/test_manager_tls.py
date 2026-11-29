"""TLS do Manager como processo: tls init/renew/status com o openssl real, serve com HTTPS.

Em ``127.0.0.1`` (abrir uma porta fora do loopback no Windows traria o aviso do firewall); a
recusa de um endereço externo sem TLS é conferida aqui sem abrir a porta. Também: cabeçalhos
de proxy ignorados no IP do rate limit e da auditoria.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import subprocess
import sys

import pytest

from tests.manager.server import Server, free_port
from tsm_common.x509 import fingerprint, single_certificate
from tsm_manager.config import default_openssl

pytestmark = pytest.mark.integration


def https_get(srv: Server, path: str, *, context: ssl.SSLContext | None = None) -> int:
    context = context or ssl.create_default_context(cafile=str(srv.ca_file))
    conn = http.client.HTTPSConnection("127.0.0.1", srv.port, timeout=30, context=context)
    try:
        conn.request("GET", path)
        return conn.getresponse().status
    finally:
        conn.close()


@pytest.fixture
def tls_srv(tmp_path):
    srv = Server(tmp_path, tls=True)
    srv.cli("migrate")
    yield srv
    srv.stop()


def test_init_status_and_https(tls_srv):
    srv = tls_srv
    r = srv.cli("tls", "init", "--ip", "127.0.0.1", "--dns", "localhost")
    assert "CA criada em" in r.stdout and "servidor: 127.0.0.1, localhost" in r.stdout
    openssl = subprocess.run([default_openssl(), "x509", "-in", str(srv.ca_file), "-noout",
                              "-fingerprint", "-sha256"], capture_output=True, text=True,
                             check=True).stdout.strip().split("=", 1)[1]
    expected = "SHA256:" + openssl
    assert f"CA fingerprint: {expected}" in r.stdout
    assert fingerprint(single_certificate(srv.ca_file.read_bytes())) == expected
    status = srv.cli("tls", "status")
    assert status.stdout.endswith("tls: ok\n") and f"CA fingerprint: {expected}" in status.stdout
    assert srv.cli("tls", "init", "--ip", "127.0.0.1", ok=(3,)).stderr.count("tls renew") == 1

    srv.start()
    assert f"API em https://127.0.0.1:{srv.port} (TLS)" in srv.log.read_text("utf-8")
    assert https_get(srv, "/health") == 200

    # TLS 1.1 recusado; 1.2 e 1.3 aceitos
    for version, accepted in ((ssl.TLSVersion.TLSv1_2, True), (ssl.TLSVersion.TLSv1_3, True)):
        ctx = ssl.create_default_context(cafile=str(srv.ca_file))
        ctx.minimum_version = ctx.maximum_version = version
        assert https_get(srv, "/health", context=ctx) == 200, version
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.load_verify_locations(srv.ca_file)
    old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    old.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ssl.SSLError):
        https_get(srv, "/health", context=old)

    # http:// na porta TLS: a API não responde
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    try:
        conn.request("GET", "/health")
        assert conn.getresponse().status == 400  # o uvicorn recusa sem TLS, sem a API
    except (http.client.RemoteDisconnected, ConnectionError, http.client.BadStatusLine):
        pass
    finally:
        conn.close()

    # outra CA: recusa no handshake
    with pytest.raises(ssl.SSLCertVerificationError):
        https_get(srv, "/health", context=ssl.create_default_context())


def test_renew_needs_a_restart_and_keeps_the_ca(tls_srv):
    srv = tls_srv
    srv.cli("tls", "init", "--ip", "127.0.0.1")
    srv.start()
    ca = srv.ca_file.read_bytes()
    before = ssl.get_server_certificate(("127.0.0.1", srv.port))
    r = srv.cli("tls", "renew")
    assert "reinicie o serviço" in r.stdout and srv.ca_file.read_bytes() == ca
    assert ssl.get_server_certificate(("127.0.0.1", srv.port)) == before  # ainda o antigo
    srv.restart()
    after = ssl.get_server_certificate(("127.0.0.1", srv.port))
    assert after != before and https_get(srv, "/health") == 200


def test_serve_refusals_before_opening_the_port(tmp_path, tls_srv):
    srv = tls_srv
    # sem certificado: o serve para antes de abrir a porta
    r = subprocess.run([sys.executable, "-m", "tsm_manager", "serve", "--config", str(srv.cfg)],
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 1 and "arquivo TLS ausente" in r.stderr and "tls init" in r.stderr
    # sem TLS, fora do loopback: recusa com 2, sem abrir a porta
    plain = Server(tmp_path / "plain")
    plain.cli("migrate")
    port = free_port()
    r = subprocess.run([sys.executable, "-m", "tsm_manager", "serve", "--config",
                        str(plain.cfg), "--host", "0.0.0.0", "--port", str(port)],
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 2 and "com TLS" in r.stderr
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=2).close()


def test_proxy_headers_do_not_change_the_rate_limit_ip(tmp_path):
    srv = Server(tmp_path)
    srv.cli("migrate")
    srv.init_project("demo")
    srv.start()
    try:
        body = json.dumps({"purpose": "login", "fingerprint": "SHA256:" + "A" * 43})
        statuses = []
        for _ in range(21):
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30,
                                              source_address=("127.0.0.97", 0))
            conn.request("POST", "/auth/challenge", body=body, headers={
                "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.7",
                "Forwarded": "for=203.0.113.8", "X-Real-IP": "203.0.113.9"})
            statuses.append(conn.getresponse().status)
            conn.close()
        assert statuses[-1] == 429 and statuses.count(429) == 1
        events = srv.audit("rate_limited")
        assert [e["ip"] for e in events] == ["127.0.0.97"]
        ips = {e.get("ip") for e in srv.audit("auth_refused") + srv.audit("rate_limited")}
        assert not ips & {"203.0.113.7", "203.0.113.8", "203.0.113.9"}
    finally:
        srv.stop()
