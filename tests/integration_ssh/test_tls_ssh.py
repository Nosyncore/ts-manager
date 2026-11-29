"""API por HTTPS no contêiner de produção (``linux/arm64``), como vai para a VM.

A imagem é a de produção, sem ``socat``: o Manager escuta em ``0.0.0.0:8443`` com TLS e o
``tsm`` do Windows chega a ele pela porta publicada em ``127.0.0.1`` do host, com a CA
privada gerada como no procedimento (``tsm-manager tls init`` como root, num contêiner de
uma vez sobre o volume). Portas fixas no host, repetidas a cada subida.

- sem certificado o contêiner não sobe; depois do ``tls init``, donos e modos conferidos;
- cadastro com ``--ca-file``, aprovação, ``bind`` com o Mutagen pelo gate, publicação e
  ``pull``, tudo por ``https://``;
- TLS 1.1 recusado, ``http://`` sem resposta da API, outra CA recusada (código 3, nada
  enviado);
- ``tls renew`` + ``docker restart``: o ``tsm`` e o Mutagen seguem sem mudança;
- o IP da auditoria e do rate limit é o par TCP visto no contêiner, com os cabeçalhos de
  proxy ignorados;
- capacidades iguais às da lista mínima.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import time
from collections.abc import Iterator

import pytest

from tests.integration.conftest import DEMO, wait_until
from tests.integration_ssh.conftest import (
    CONTAINER_CAPABILITIES,
    PLATFORM,
    SERVER_CONFIG,
    TLS_API_PORT,
    VENV,
    MgrContainer,
    capability_args,
    check_image_files,
    container_running,
    docker,
    host_keys_of,
    server_config,
    wait_server,
    write_server_config,
)
from tests.integration_ssh.device_box import BoxManager, BoxPc, approve, bind
from tsm_client.cli import EXIT_MUTAGEN, EXIT_REFUSED
from tsm_client.home import Home
from tsm_common.x509 import fingerprint, single_certificate
from tsm_manager.config import default_openssl

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

SPELLS = "data/scripts/spells.lua"
world: dict = {}


def free_ports(count: int) -> list[int]:
    socks = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


class TlsServer:
    """Contêiner de produção com a API por TLS, no mesmo volume e nas mesmas portas."""

    def __init__(self, image: str, volume: str) -> None:
        self.image = image
        self.volume = volume
        self.ports = dict(zip((22, TLS_API_PORT), free_ports(2), strict=True))
        self.names: list[str] = []

    @property
    def name(self) -> str:
        return self.names[-1]

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.ports[TLS_API_PORT]}"

    def config(self) -> dict:
        data = server_config()
        data["ssh"].update({"host": "127.0.0.1", "port": self.ports[22]})
        return data

    def run(self) -> str:
        self.names.append(f"tsm-server-tls-{os.urandom(4).hex()}")
        published = [a for inside, host in self.ports.items()
                     for a in ("-p", f"127.0.0.1:{host}:{inside}")]
        docker("run", "-d", "--platform", PLATFORM, "--name", self.name, *capability_args(),
               *published, "-v", f"{self.volume}:/srv/ts", self.image)
        return self.name

    def tls(self, *args: str) -> subprocess.CompletedProcess:
        """``tsm-manager tls`` como root num contêiner de uma vez (o procedimento)."""
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint",
                      f"{VENV}/tsm-manager", "-v", f"{self.volume}:/srv/ts", self.image,
                      "tls", *args, "--config", SERVER_CONFIG, timeout=300)

    def as_root(self, script: str) -> str:
        return docker("run", "--rm", "--platform", PLATFORM, "--entrypoint", "/bin/sh", "-v",
                      f"{self.volume}:/srv/ts", self.image, "-c", script, timeout=300).stdout

    def logs(self) -> str:
        r = docker("logs", self.name, check=False)
        return r.stdout + r.stderr

    def cleanup(self) -> None:
        for name in self.names:
            docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", self.volume, check=False)


class TlsPc(BoxPc):
    """PC que fala com a API pela porta publicada, por HTTPS (transporte real do ``tsm``)."""

    def __init__(self, *a, server: TlsServer, **kw) -> None:
        super().__init__(*a, **kw)
        self.server = server
        self.transport = None  # Toolkit(transport=None): HTTPS com a CA do config.json

    @property
    def url(self) -> str:
        return self.server.url


def wait_exit(name: str, timeout: float = 300) -> int:
    wait_until(lambda: not container_running(name), timeout, 1, f"saída de {name}")
    return int(docker("inspect", "-f", "{{.State.ExitCode}}", name).stdout.strip())


def https(url_port: int, path: str = "/health", *, context: ssl.SSLContext,
          headers: dict[str, str] | None = None, body: bytes | None = None,
          method: str = "GET") -> int:
    conn = http.client.HTTPSConnection("127.0.0.1", url_port, timeout=60, context=context)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        return conn.getresponse().status
    finally:
        conn.close()


@pytest.fixture(scope="module")
def server(server_image) -> Iterator[TlsServer]:
    s = TlsServer(server_image, f"tsm-server-tls-srv-{os.urandom(4).hex()}")
    try:
        write_server_config(server_image, s.volume, s.config(), tls_ip=None)
        yield s
    finally:
        s.cleanup()


# ---------------------------------------------------------------- subida e certificado


def test_start_without_certificate_then_tls_init(server, tmp_path_factory):
    first = server.run()
    assert wait_exit(first) == 1
    text = server.logs()
    assert "/srv/ts/tls ausente; gere com 'tsm-manager tls init" in text, text
    out = server.tls("init", "--ip", "127.0.0.1").stdout
    assert "CA criada em /srv/ts/tls" in out and "servidor: 127.0.0.1, válido até" in out
    stat = server.as_root("stat -c '%n %U:%G %a' /srv/ts/tls /srv/ts/tls/ca /srv/ts/tls/ca/ca.key"
                          " /srv/ts/tls/ca.crt /srv/ts/tls/server.crt /srv/ts/tls/server.key")
    assert stat.splitlines() == [
        "/srv/ts/tls root:root 755", "/srv/ts/tls/ca root:root 700",
        "/srv/ts/tls/ca/ca.key root:root 600", "/srv/ts/tls/ca.crt root:root 644",
        "/srv/ts/tls/server.crt root:root 644", "/srv/ts/tls/server.key root:tsm-manager 640"]
    ca = tmp_path_factory.mktemp("tls-ca") / "ca.crt"
    ca.write_text(server.as_root("cat /srv/ts/tls/ca.crt"), encoding="ascii")
    printed = [line for line in out.splitlines() if line.startswith("CA fingerprint: ")]
    assert printed == [f"CA fingerprint: {fingerprint(single_certificate(ca.read_bytes()))}"]
    world["ca"] = ca

    start = time.monotonic()
    server.run()
    wait_server(server.name)
    check_image_files(server.name)
    world["start_s"] = round(time.monotonic() - start, 1)
    text = server.logs()
    assert "API em https://0.0.0.0:8443 (TLS)" in text, text
    assert https(server.ports[TLS_API_PORT], context=ssl.create_default_context(
        cafile=str(ca))) == 200
    print(f"\nsubida com TLS: {world['start_s']} s")


@pytest.fixture(scope="module")
def box(server) -> BoxManager:
    assert "ca" in world, "a subida com TLS falhou"
    c = MgrContainer(server.name, server.volume, server.ports[22], host_keys_of(server.name))
    b = BoxManager(c)
    docker("cp", f"{DEMO}{os.sep}.", f"{server.name}:/opt/demo")
    b.cli("init-project", "--project", "demo", "--from", "/opt/demo")
    return b


@pytest.fixture(scope="module")
def pcs(server, box, tmp_path_factory, mutagen_exe, ssh_dir) -> Iterator[dict[str, TlsPc]]:
    base = tmp_path_factory.mktemp("tls-pcs")
    pcs = {name: TlsPc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir,
                       server=server)
           for name, n in (("admin", 1), ("ana", 2), ("outro", 3))}
    try:
        yield pcs
    finally:
        for pc in pcs.values():
            pc.teardown()


# ---------------------------------------------------------------- uso pelo tsm


def test_enroll_bind_publish_and_pull_over_https(server, box, pcs):
    admin, ana = pcs["admin"], pcs["ana"]
    ca = world["ca"]
    boot = json.loads(box.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = admin.json("enroll", "--manager", admin.url, "--invite", boot["code"], "--name",
                     "Admin", "--ca-file", str(ca))
    assert res["ca_fingerprint"] == fingerprint(single_certificate(ca.read_bytes()))
    box.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    world["admin"] = res
    inv = admin.json("admin", "invite", "create", "--project", "demo")
    world["ana"] = ana.json("enroll", "--manager", ana.url, "--invite", inv["code"], "--name",
                            "Ana", "--ca-file", str(ca))
    approve(admin, world["ana"])
    start = time.monotonic()
    for pc in (admin, ana):
        bind(pc)
    wait_until(lambda: admin.connected() and ana.connected(), 180, 1, "sessões conectadas")
    world["bind_s"] = round(time.monotonic() - start, 1)
    ana.edit(SPELLS, b"mana = 20", b"mana = 21")
    assert "publicado: r2" in ana.tsm("publish", SPELLS, "-m", "mana")[1]
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 21" in (admin.work / SPELLS).read_bytes()
    since = box.now()
    report = admin.tsm("doctor", expect=None)[1]
    assert "ok  tls: TLSv1.3, 127.0.0.1, válido até" in report and "ok  health: ok" in report
    binding = admin.json("whoami")["bindings"][0]["id"]
    assert (f"ok  ssh {binding}: porta 127.0.0.1:{server.ports[22]} aberta, chave de host "
            "confere") in report, report
    assert f"ok  chave de host {binding}: igual à do Manager (1 chave(s))" in report, report
    log = box.sshd_log(since)
    assert "tsm-ssh-gate:" not in log  # a sonda não usa a chave nem chega ao gate
    print(f"\nbind de dois dispositivos por HTTPS: {world['bind_s']} s")


def test_protocol_refusals(server, box, pcs, tmp_path):
    port = server.ports[TLS_API_PORT]
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.load_verify_locations(world["ca"])
    old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    old.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ssl.SSLError):
        https(port, context=old)
    tls12 = ssl.create_default_context(cafile=str(world["ca"]))
    tls12.maximum_version = ssl.TLSVersion.TLSv1_2
    assert https(port, context=tls12) == 200
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("GET", "/health")
        status = conn.getresponse().status
    except (http.client.RemoteDisconnected, ConnectionError, http.client.BadStatusLine):
        status = None
    finally:
        conn.close()
    assert status in (None, 400)  # sem TLS: a API não responde

    # outra CA no PC: recusa no handshake, nenhum desafio chega ao Manager
    other_ca = tmp_path / "outra-ca"
    other_ca.mkdir()
    subprocess.run([default_openssl(), "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(other_ca / "k"),
                    "-subj", "/CN=outra", "-days", "1", "-out", str(other_ca / "ca.crt"),
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign"], check=True,
                   capture_output=True)
    (other_ca / "k").unlink()
    before = len(box.rows("SELECT id FROM auth_challenges"))
    code, _, err = pcs["outro"].tsm("enroll", "--manager", server.url, "--invite",
                                    "tsm-inv-" + "a" * 26, "--name", "X", "--ca-file",
                                    str(other_ca / "ca.crt"), expect=None)
    assert code == EXIT_REFUSED and "certificado do Manager" in err
    assert len(box.rows("SELECT id FROM auth_challenges")) == before


def test_renew_and_restart_keep_the_clients(server, box, pcs):
    admin, ana = pcs["admin"], pcs["ana"]
    port = server.ports[TLS_API_PORT]
    before = ssl.get_server_certificate(("127.0.0.1", port))
    out = docker("exec", server.name, f"{VENV}/tsm-manager", "tls", "renew", "--config",
                 SERVER_CONFIG, timeout=300).stdout
    assert "reinicie o serviço" in out
    start = time.monotonic()
    docker("restart", server.name, timeout=300)
    wait_server(server.name)
    up_s = time.monotonic() - start
    assert ssl.get_server_certificate(("127.0.0.1", port)) != before
    assert admin.json("whoami")["device"]["status"] == "active"
    wait_until(lambda: admin.connected() and ana.connected(), 300, 1, "Mutagen reconectado")
    reconnect_s = time.monotonic() - start
    ana.edit(SPELLS, b"mana = 21", b"mana = 22")
    assert "publicado: r3" in ana.tsm("publish", SPELLS, "-m", "mana 22")[1]
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 22" in (admin.work / SPELLS).read_bytes()
    print(f"\nrenew + restart: de pé em {up_s:.1f} s, Mutagen reconectado em "
          f"{reconnect_s:.1f} s")


def test_doctor_reports_ssh_failures_with_the_next_action(server, box, pcs):
    admin = pcs["admin"]
    binding = admin.json("whoami")["bindings"][0]["id"]
    known = Home(admin.home).known_hosts
    original = known.read_bytes()
    other = box.c.sh("rm -f /tmp/outra-chave /tmp/outra-chave.pub && ssh-keygen -q -t ed25519 "
                     "-N '' -f /tmp/outra-chave </dev/null >/dev/null && "
                     "cut -d' ' -f1,2 /tmp/outra-chave.pub").stdout.strip()
    assert other.startswith("ssh-ed25519 "), other
    known.write_bytes(re.sub(rb"ssh-ed25519 \S+", other.encode(), original))
    try:
        code, out, _ = admin.tsm("doctor", expect=None)
    finally:
        known.write_bytes(original)
    assert code == EXIT_MUTAGEN
    assert (f"ERRO ssh {binding}: a chave de host do servidor não é a recebida do Manager: "
            "atualize com 'tsm bind --project demo'") in out, out
    docker("stop", "-t", "30", server.name, timeout=120)
    try:
        code, out, _ = admin.tsm("doctor", expect=None)
    finally:
        docker("start", server.name, timeout=120)
        wait_server(server.name)
    assert code == EXIT_MUTAGEN
    assert re.search(rf"ERRO ssh {binding}: sem conexão SSH com 127\.0\.0\.1:{server.ports[22]}"
                     r" \(Connection (refused|reset|closed)", out), out
    assert f"ERRO chave de host {binding}: " in out, out
    print(f"\ndoctor com a porta fechada:\n{out}")


def test_capabilities_are_the_minimal_list(server):
    text = docker("exec", server.name, "capsh", "--print").stdout
    current = next(line for line in text.splitlines() if line.startswith("Current:"))
    # "Current: cap_chown,cap_dac_override,...=ep"
    found = {c.strip().upper().removeprefix("CAP_")
             for c in current.split(":", 1)[1].strip().split("=", 1)[0].split(",")}
    assert found == {c.upper().removeprefix("CAP_") for c in CONTAINER_CAPABILITIES}, current


def test_audit_ip_is_the_tcp_peer_and_proxy_headers_are_ignored(server, box):
    """Por último: o 429 bloqueia por um minuto o endereço que os PCs dividem."""
    port = server.ports[TLS_API_PORT]
    context = ssl.create_default_context(cafile=str(world["ca"]))
    body = json.dumps({"purpose": "login", "fingerprint": "SHA256:" + "A" * 43}).encode()
    headers = {"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.7",
               "Forwarded": "for=203.0.113.8", "X-Real-IP": "203.0.113.9"}
    statuses = [https(port, "/auth/challenge", context=context, headers=headers, body=body,
                      method="POST") for _ in range(25)]
    assert 429 in statuses
    events = box.audit("rate_limited")
    assert len({e["ip"] for e in events}) == 1, events
    peer = events[-1]["ip"]
    assert peer not in ("127.0.0.1", "203.0.113.7", "203.0.113.8", "203.0.113.9"), peer
    # o mesmo endereço que o contêiner vê como par TCP da porta publicada
    seen = docker("exec", server.name, "sh", "-c",
                  "ss -Htn state established '( sport = :8443 )' 2>/dev/null || true",
                  check=False).stdout
    print(f"\nIP de origem visto pelo Manager pela porta publicada: {peer}"
          + (f" (ss: {seen.split()[-1] if seen.split() else '-'})" if seen else ""))
    world["peer"] = peer
