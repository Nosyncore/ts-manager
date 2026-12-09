"""Servidor instalado num host real (``-m remote``): controles verificados pelo túnel ou
direto pelo endereço público.

O host roda o contêiner ``tsm-server`` pela unit do systemd. Com as portas só no loopback
dele, esta máquina chega à API e ao sshd dos dispositivos por um túnel SSH aberto antes
(``ssh -N -L 127.0.0.1:8443:127.0.0.1:443 -L 127.0.0.1:2222:127.0.0.1:2222 <alias>``) e a
config do Manager aponta o SSH para o túnel (``ssh.host`` 127.0.0.1); com as portas no
endereço externo, a API e o SSH são acessados direto e o ``ssh.host`` é o host da URL da
API. O SSH direto da suíte usa sempre o host da URL da API. O projeto de teste já existe
(``tsm-server-cli init-project``).

Ativação (sem estas variáveis a suíte é pulada):
  TSM_REMOTE_SERVER_API       URL da API (ex.: https://127.0.0.1:8443 pelo túnel)
  TSM_REMOTE_SERVER_SSH_PORT  porta do sshd dos dispositivos (a local, pelo túnel)
  TSM_REMOTE_SERVER_CA        ca.crt copiado do host
  TSM_REMOTE_ADMIN_ALIAS      alias de administração (VM), ou
  TSM_REMOTE_ADMIN_DOCKER     contêiner do host (ensaio local)
Opcionais: TSM_REMOTE_SERVER_PROJECT (padrão vm-check), TSM_REMOTE_SERVER_BIND (endereço
das portas no host, padrão 127.0.0.1), TSM_REMOTE_SERVER_SSHD_SHA256 (hash do
sshd_config do host antes da instalação), TSM_REMOTE_SERVER_PEER_IP (IP de origem desta
máquina, com a API e o SSH acessados direto, sem túnel: o 429 e as linhas ``request`` do
journald têm de mostrá-lo; o ``SSH_CLIENT`` de uma conexão de administração serve) e
TSM_REMOTE_ADMIN_LOG (registro dos comandos).

Cobre: HTTPS e CA conferida; cadastro, aprovação, bind, publicação e pull; donos e modos
do tree/ vistos do host (diretórios aninhados antes e depois da primeira sincronização);
gate, encaminhamentos e PTY; dispositivo pendente sem SSH; capacidades; contas só no
contêiner; sudo do Manager; recusas do gate e linhas do Manager no journald, sem segredos;
rate limit e cabeçalhos de proxy; portas publicadas; revogação com as sessões conectadas
(60 s sem reconexão) e conta expirada recusada mesmo com a chave.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import re
import shlex
import ssl
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.integration.conftest import wait_until
from tests.integration_ssh import traffic
from tests.integration_ssh.conftest import SSH_DIR
from tests.integration_ssh.device_box import GATE_MESSAGE, KEYS_DIR, reaches_gate
from tests.remote.server_vm import (
    Admin,
    ApiClient,
    RemoteBox,
    RemoteContainer,
    RemotePc,
    expected_peer_ip,
    load_enabled,
    traffic_bytes,
)
from tests.manager.identity_http import Device
from tests.sshsig_signer import SigningDevice, keygen_path
from tests.transport_config import BindingSpec, transport_config
from tsm_client.adapters.mutagen import MutagenAdapter, SubprocessRunner, mutagen_env, pins
from tsm_client.cli import EXIT_IDENTITY, EXIT_REFUSED
from tsm_client.cli import run as cli_run
from tsm_client.rules import ProjectRules
from tsm_common.x509 import fingerprint, single_certificate
from tsm_manager.config import default_openssl

pytestmark = [pytest.mark.remote, pytest.mark.timeout(3600)]

PROJECT = os.environ.get("TSM_REMOTE_SERVER_PROJECT", "vm-check")
BIND = os.environ.get("TSM_REMOTE_SERVER_BIND", "127.0.0.1")
PEER_IP = expected_peer_ip(os.environ)
LOAD = load_enabled(os.environ)
TRAFFIC_BYTES = traffic_bytes(os.environ)
BIG = "data/big.bin"
CONCURRENT = 8
EXTRA_READS = 3
AUTH_PAUSE_S = 65  # balde de autenticação cheio de novo (20 por minuto por IP)
PACE_S = 15  # 4 requisições de autenticação por dispositivo: 16 por minuto
KEYGEN = keygen_path(SSH_DIR)
load = pytest.mark.skipif(not LOAD, reason="carga só com TSM_REMOTE_SERVER_LOAD=1")
SPELLS = "data/scripts/spells.lua"
CAPABILITIES = {"cap_chown", "cap_dac_override", "cap_fowner", "cap_kill", "cap_setgid",
                "cap_setuid", "cap_sys_chroot"}
NESTED_BEFORE = "data/vm/a/b/c/d/e"
NESTED_AFTER = "data/vm/a/b/c/d/e/f/g/h/i/j"
world: dict = {}


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip("servidor não configurado (TSM_REMOTE_SERVER_API, "
                    "TSM_REMOTE_SERVER_SSH_PORT, TSM_REMOTE_SERVER_CA e "
                    "TSM_REMOTE_ADMIN_ALIAS ou TSM_REMOTE_ADMIN_DOCKER)")
    return value


@pytest.fixture(scope="module")
def target(tmp_path_factory) -> dict:
    api = _env("TSM_REMOTE_SERVER_API")
    port = int(_env("TSM_REMOTE_SERVER_SSH_PORT"))
    ca = Path(_env("TSM_REMOTE_SERVER_CA"))
    log = Path(os.environ.get("TSM_REMOTE_ADMIN_LOG")
               or tmp_path_factory.mktemp("admin") / "admin-commands.txt")
    admin = Admin.from_env(log)
    if admin is None:
        _env("TSM_REMOTE_ADMIN_ALIAS")
    print(f"\ncomandos de administração registrados em {log}")
    return {"api": api, "port": port, "ca": ca, "admin": admin}


@pytest.fixture(scope="module")
def box(target) -> RemoteBox:
    admin = target["admin"]
    probe = RemoteContainer("tsm-server", "", target["port"], [], admin=admin)
    keys = [k for k in probe.sh("cat /srv/ts/ssh/ssh_host_*_key.pub").stdout.splitlines()
            if k.strip()]
    host = urlsplit(target["api"]).hostname
    return RemoteBox(RemoteContainer("tsm-server", "", target["port"], keys, ssh_host=host,
                                     admin=admin))


@pytest.fixture(scope="module")
def pcs(target, box, tmp_path_factory, mutagen_exe) -> Iterator[dict[str, RemotePc]]:
    if not (SSH_DIR / "ssh.exe").is_file() and not (SSH_DIR / "ssh").is_file():
        pytest.fail(f"OpenSSH não encontrado em {SSH_DIR} (defina TSM_SSH_PATH)")
    base = tmp_path_factory.mktemp("vm-pcs")
    pcs = {name: RemotePc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=SSH_DIR,
                          api=target["api"])
           for name, n in (("admin", 1), ("ana", 2), ("pendente", 3), ("outro", 4),
                           ("trafego", 5))}
    try:
        yield pcs
    finally:
        for pc in pcs.values():
            pc.teardown()


def https(target: dict, path: str = "/health", *, context: ssl.SSLContext | None = None,
          headers: dict[str, str] | None = None, body: bytes | None = None,
          method: str = "GET") -> int:
    url = urlsplit(target["api"])
    context = context or ssl.create_default_context(cafile=str(target["ca"]))
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=60, context=context)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        return conn.getresponse().status
    finally:
        conn.close()


def bind(pc: RemotePc) -> dict:
    return pc.json("bind", "--project", PROJECT, "--local", str(pc.work), "--wait", "300")


def tree_entries(box: RemoteBox, account: str) -> dict[str, str]:
    """``<grupo numérico> <modo> <tipo>`` de cada entrada do ``tree/``, lido do host."""
    root = f"/srv/tsm/projects/{PROJECT}/workspaces/{account}/tree"
    out = box.c.admin.run(["find", root, "-mindepth", "1", "-printf",
                           r"%G %m %y %P\n"]).stdout
    return {line.split(" ", 3)[3]: " ".join(line.split(" ", 3)[:3])
            for line in out.splitlines() if line.strip()}


# ---------------------------------------------------------------- TLS


def test_https_only_with_the_private_ca(target):
    ca = target["ca"]
    world["ca_fingerprint"] = fingerprint(single_certificate(ca.read_bytes()))
    assert https(target) == 200
    url = urlsplit(target["api"])
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.load_verify_locations(ca)
    old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    old.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ssl.SSLError):
        https(target, context=old)
    conn = http.client.HTTPConnection(url.hostname, url.port or 443, timeout=30)
    try:
        conn.request("GET", "/health")
        status = conn.getresponse().status
    except (http.client.RemoteDisconnected, ConnectionError, http.client.BadStatusLine):
        status = None
    finally:
        conn.close()
    assert status in (None, 400)  # sem TLS: a API não responde


# ---------------------------------------------------------------- uso pelo tsm e donos no disco


def test_enroll_bind_publish_and_pull(target, box, pcs):
    admin, ana = pcs["admin"], pcs["ana"]
    ca = str(target["ca"])
    world["since"] = box.host_now()
    boot = json.loads(box.cli("bootstrap-admin", "--project", PROJECT, "--json").stdout)
    world["codes"] = [boot["code"]]
    res = admin.json("enroll", "--manager", admin.url, "--invite", boot["code"], "--name",
                     "Admin", "--ca-file", ca)
    assert res["ca_fingerprint"] == world["ca_fingerprint"]
    box.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    inv = admin.json("admin", "invite", "create", "--project", PROJECT)
    world["codes"].append(inv["code"])
    res = ana.json("enroll", "--manager", ana.url, "--invite", inv["code"], "--name", "Ana",
                   "--ca-file", ca)
    admin.tsm("admin", "requests", "approve", res["device_id"], "--fingerprint",
              res["fingerprint"])
    start = time.monotonic()
    bind(admin)
    bind(ana)  # exige a pasta local vazia; o upload só começa no fim do bind
    (ana.work / NESTED_BEFORE).mkdir(parents=True, exist_ok=True)
    (ana.work / NESTED_BEFORE / "antes.txt").write_text("antes\n", encoding="utf-8")
    wait_until(lambda: admin.connected() and ana.connected(), 300, 2, "sessões conectadas")
    world["bind_s"] = round(time.monotonic() - start, 1)
    (ana.work / NESTED_AFTER).mkdir(parents=True, exist_ok=True)
    (ana.work / NESTED_AFTER / "depois.txt").write_text("depois\n", encoding="utf-8")
    ana.edit(SPELLS, b"mana = 20", b"mana = 21")
    out = ana.tsm("publish", SPELLS, f"{NESTED_BEFORE}/antes.txt",
                  f"{NESTED_AFTER}/depois.txt", "-m", "vm")[1]
    assert "publicado: r2" in out, out
    admin.tsm("pull", "--wait", "300")
    assert b"mana = 21" in (admin.work / SPELLS).read_bytes()
    assert (admin.work / NESTED_AFTER / "depois.txt").read_text("utf-8") == "depois\n"
    report = admin.tsm("doctor", expect=None)[1]
    assert "ok  health: ok" in report and "ok  tls: " in report, report
    print(f"\nbind de dois dispositivos: {world['bind_s']} s")


def test_tree_entries_on_ext4_belong_to_the_workspace_group(box, pcs):
    """No disco do host: tudo no tree/ com o grupo tsm-ws (19003) e 0750/0640, nos
    diretórios aninhados criados antes e depois da primeira sincronização do upload."""
    entries = tree_entries(box, pcs["ana"].account)
    nested = [p for p in entries if p.startswith("data/vm")]
    assert len([p for p in nested if entries[p].endswith(" d")]) == 11, nested
    wrong = {p: v for p, v in entries.items()
             if v not in ("19003 750 d", "19003 640 f")}
    assert not wrong, wrong
    fs = box.c.admin.run(["find", f"/srv/tsm/projects/{PROJECT}/workspaces", "-maxdepth",
                          "0", "-printf", r"%F\n"]).stdout.strip()
    print(f"\ntree/ com {len(entries)} entradas, sistema de arquivos {fs}")
    world["fs"] = fs


def test_other_ca_is_refused_before_any_request(target, box, pcs, tmp_path):
    other = tmp_path / "outra-ca"
    other.mkdir()
    subprocess.run([default_openssl(), "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(other / "k"),
                    "-subj", "/CN=outra", "-days", "1", "-out", str(other / "ca.crt"),
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign"], check=True,
                   capture_output=True)
    (other / "k").unlink()
    before = len(box.rows("SELECT id FROM auth_challenges"))
    code, _, err = pcs["outro"].tsm("enroll", "--manager", target["api"], "--invite",
                                    "tsm-inv-" + "a" * 26, "--name", "X", "--ca-file",
                                    str(other / "ca.crt"), expect=None)
    assert code == EXIT_REFUSED and "certificado do Manager" in err
    assert len(box.rows("SELECT id FROM auth_challenges")) == before


# ---------------------------------------------------------------- SSH dos dispositivos


@pytest.mark.parametrize("command", [None, "id", "sh -c id", "scp -t /tmp",
                                     "/usr/lib/openssh/sftp-server"])
def test_gate_refuses_everything_but_the_agent(box, pcs, command):
    ana = pcs["ana"]
    r = ana.ssh() if command is None else ana.ssh(command)
    assert reaches_gate(r), (r.returncode, r.stdout, r.stderr)
    assert r.stdout == ""


def test_forwarding_and_tty_are_refused(box, pcs):
    ana = pcs["ana"]
    r = ana.ssh_as(ana.account, options=("-W", "127.0.0.1:8443"))
    assert r.returncode == 255 and "administratively prohibited" in r.stderr, r.stderr
    r = ana.ssh_as(ana.account, options=("-N", "-o", "ExitOnForwardFailure=yes", "-R",
                                         "0:127.0.0.1:8443"), timeout=60)
    assert r.returncode == 255 and "remote port forwarding failed" in r.stderr, r.stderr
    r = ana.ssh_as(ana.account, "true", options=("-tt",))
    assert r.returncode == 255 and "PTY allocation request failed" in r.stderr, r.stderr


def test_sftp_subsystem_is_absent(box, pcs, tmp_path):
    ana = pcs["ana"]
    batch = tmp_path / "batch.txt"
    batch.write_text("ls\n", encoding="utf-8")
    since = box.now()
    r = subprocess.run([ana.tool("sftp"), *ana.direct_options(), "-P", str(box.c.port), "-b",
                        str(batch), f"{ana.account}@{box.c.ssh_host}"], env=ana.ssh_env(),
                       stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                       errors="replace", timeout=90, check=False)
    assert r.returncode != 0, r.stdout
    log = box.sshd_log(since)
    assert f"subsystem request for sftp by user {ana.account} failed" in log, r.stderr


def test_pending_device_has_no_ssh(target, box, pcs):
    admin, pending = pcs["admin"], pcs["pendente"]
    inv = admin.json("admin", "invite", "create", "--project", PROJECT)
    world["codes"].append(inv["code"])
    res = pending.json("enroll", "--manager", pending.url, "--invite", inv["code"], "--name",
                       "Pendente", "--ca-file", str(target["ca"]))
    assert box.device(res["device_id"])["ssh_account"] is None
    from tests.integration_ssh.device_box import account_of

    account = account_of(res["device_id"])
    since = box.now()
    r = pending.ssh_as(account, "true")
    assert r.returncode == 255 and GATE_MESSAGE not in r.stderr
    assert f"Invalid user {account}" in box.sshd_log(since), r.stderr


# ---------------------------------------------------------------- contêiner e host


def test_capabilities_and_no_new_privileges(box):
    caps = box.c.sh("capsh --print").stdout
    current = re.search(r"^Current:\s*(\S+)", caps, re.MULTILINE).group(1)
    assert set(current.split("=")[0].split(",")) == CAPABILITIES, caps
    inspect = json.loads(box.c.admin.run(["docker", "inspect", "-f",
                                          "{{json .HostConfig}}", "tsm-server"]).stdout)
    assert inspect["CapDrop"] == ["ALL"]
    assert {c.upper().removeprefix("CAP_") for c in inspect["CapAdd"]} == {
        c.upper().removeprefix("CAP_") for c in CAPABILITIES}
    assert not inspect["Privileged"]
    pid = box.c.sh("pgrep -o -u tsm-manager -f 'tsm-manager serve'").stdout.split()[0]
    status = box.c.sh(f"cat /proc/{pid}/status").stdout
    assert re.search(r"^NoNewPrivs:\s+0$", status, re.MULTILINE), status


def test_manager_sudo_allows_only_the_helper(box):
    out = box.c.sh("sudo -n -l", user="tsm-manager").stdout
    rules = [line.strip() for line in out.splitlines() if "NOPASSWD" in line]
    assert rules == ["(root) NOPASSWD: /usr/local/libexec/tsm-provision"], out
    for cmd in ("sudo -n /bin/sh -c id", "sudo -n -u nobody /usr/local/libexec/tsm-provision",
                "sudo -n env X=1 /usr/local/libexec/tsm-provision"):
        assert box.c.sh(cmd, user="tsm-manager", check=False).returncode == 1, cmd


def test_device_accounts_exist_only_in_the_container(box):
    host = box.c.admin.run(["getent", "passwd"]).stdout
    assert not [line for line in host.splitlines() if line.startswith("tsm-")], host
    expected = os.environ.get("TSM_REMOTE_SERVER_SSHD_SHA256")
    if expected:
        out = box.c.admin.run(["sha256sum", "/etc/ssh/sshd_config"]).stdout
        assert out.split()[0] == expected


def test_published_ports(box):
    listening = box.c.admin.run(["ss", "-Hlnt"]).stdout.splitlines()
    ours = [line.split()[3] for line in listening
            if re.search(r":(443|2222)$", line.split()[3])]
    assert ours, listening
    if BIND == "127.0.0.1":
        assert sorted(ours) == ["127.0.0.1:2222", "127.0.0.1:443"], ours
    nat = box.c.admin.run(["iptables", "-t", "nat", "-S"]).stdout
    dnat = [line for line in nat.splitlines()
            if "DNAT" in line and re.search(r"--dport (443|2222)\b", line)]
    assert len(dnat) == 2, nat
    if BIND != "0.0.0.0":
        assert all(f"-d {BIND}/32" in line for line in dnat), dnat


# ---------------------------------------------------------------- logs e rate limit


def test_journal_has_the_gate_refusals_and_the_manager_lines(box, pcs):
    ana = pcs["ana"]
    since = box.host_now()
    assert reaches_gate(ana.ssh("id"))
    uid = box.c.sh(f"id -u {ana.account}").stdout.strip()
    line = (f"syslog uid={uid} user={ana.account} tsm-ssh-gate: recusado motivo=comando "
            'comando="id"')
    wait_until(lambda: line in box.journal(since), 60, 2, "recusa do gate no journald")
    journal = box.journal(world["since"])
    assert " request ip=" in journal and " event name=" in journal
    secrets = [*world["codes"], *[s for pc in pcs.values() for s in pc.secrets()]]
    assert secrets
    leaked = [s for s in secrets if s in journal]
    assert not leaked
    assert "PRIVATE KEY" not in journal
    logs = box.sshd_log()
    assert not [s for s in secrets if s in logs] and "PRIVATE KEY" not in logs


def test_rate_limit_and_proxy_headers(target, box):
    body = json.dumps({"purpose": "login", "fingerprint": "SHA256:" + "A" * 43}).encode()
    headers = {"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.7",
               "Forwarded": "for=203.0.113.8", "X-Real-IP": "203.0.113.9"}
    since = box.host_now()
    statuses = [https(target, "/auth/challenge", headers=headers, body=body, method="POST")
                for _ in range(25)]
    assert 429 in statuses
    events = box.audit("rate_limited")
    peer = events[-1]["ip"]
    assert peer not in ("203.0.113.7", "203.0.113.8", "203.0.113.9"), peer
    if PEER_IP is None:
        print(f"\nIP de origem visto pelo Manager pelo túnel: {peer}")
    else:
        assert peer == PEER_IP, peer
        journal = box.journal(since)
        assert f"request ip={PEER_IP} " in journal, journal[-2000:]
        print(f"\nIP de origem visto pelo Manager, igual ao esperado: {peer}")
    world["peer"] = peer


# ---------------------------------------------------------------- revogação e conta expirada


def test_revocation_stops_sessions_and_blocks_reconnection(box, pcs):
    admin, ana = pcs["admin"], pcs["ana"]
    wait_until(ana.connected, 180, 2, "sessões de Ana conectadas")
    assert box.account_state(ana.account)["processes"] > 0
    world["ana_key"] = " ".join(ana.home_dirs.pub_path.read_text("utf-8").split()[:2])
    since = box.now()
    out = admin.tsm("admin", "devices", "revoke", ana.device_id)[1]
    assert "SSH: done" in out, out
    state = box.account_state(ana.account)
    assert (state["key"], state["expired"], state["processes"]) == (False, True, 0), state
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        assert box.account_state(ana.account)["processes"] == 0
        assert not ana.connected()
        time.sleep(5)
    assert ana.ssh("true").returncode == 255
    assert ana.tsm("whoami", expect=None)[0] == EXIT_IDENTITY
    attempts = [line for line in box.sshd_log(since).splitlines() if ana.account in line]
    assert not any("Accepted publickey" in line for line in attempts)
    print(f"\nsshd: {len(attempts)} linhas da conta revogada em 60 s")


def test_expired_account_refuses_even_with_the_key(box, pcs):
    ana = pcs["ana"]
    account = ana.account
    c = box.c
    c.sh(f"cat > {KEYS_DIR}/{account} && chmod 0644 {KEYS_DIR}/{account}",
         input=world["ana_key"] + "\n")
    try:
        since = box.now()
        r = ana.ssh("true")
        assert r.returncode == 255 and "account has expired" in r.stderr, r.stderr
        log = box.sshd_log(since)
        assert f"Access denied for user {account} by PAM account configuration" in log, log
    finally:
        c.sh(f"rm -f {KEYS_DIR}/{account}")
    assert "verify: ok" in box.cli("verify").stdout


def test_agent_pin_matches_the_image(box):
    agent = box.c.sh("sha256sum /usr/local/lib/tsm/mutagen-agent").stdout.split()[0]
    arch = box.c.sh("uname -m").stdout.strip()
    platform = {"aarch64": "linux_arm64", "x86_64": "linux_amd64"}[arch]
    assert agent == pins.AGENT_SHA256[platform]
    revision = box.c.admin.run(["docker", "inspect", "-f",
                                '{{index .Config.Labels "org.opencontainers.image.revision"}}',
                                "tsm-server"]).stdout.strip()
    assert re.fullmatch(r"[0-9a-f]{40}", revision), revision
    print(f"\nimagem do commit {revision}")


# ---------------------------------------------------------------- carga (TSM_REMOTE_SERVER_LOAD=1)


def _auth_pause() -> None:
    """Espera o balde de autenticação do IP desta máquina encher de novo (20 por minuto)."""
    time.sleep(AUTH_PAUSE_S)


@load
def test_differential_traffic_and_large_publication(target, box, pcs, mutagen_exe, tmp_path):
    """Tráfego da sincronização diferencial até o servidor (os casos do contêiner) e a
    publicação do arquivo grande pelo ``tsm``, com o ``pull`` em outro dispositivo."""
    admin, pc = pcs["admin"], pcs["trafego"]
    _auth_pause()
    inv = admin.json("admin", "invite", "create", "--project", PROJECT)
    world["codes"].append(inv["code"])
    res = pc.json("enroll", "--manager", pc.url, "--invite", inv["code"], "--name", "Trafego",
                  "--ca-file", str(target["ca"]))
    admin.tsm("admin", "requests", "approve", res["device_id"], "--fingerprint",
              res["fingerprint"])
    bind(pc)
    wait_until(pc.connected, 300, 2, "sessões do dispositivo de tráfego conectadas")
    conn = json.loads(pc.home_dirs.connection_file(pc.binding_id).read_text("utf-8"))
    alias = f"tsm-{pc.binding_id}"
    pc.tsm("teardown")
    counts = tmp_path / "counts.json"
    with open(pc.home_dirs.ssh_config, "a", encoding="utf-8") as fh:
        fh.write("\n" + traffic.counter_config(
            "tsm-trafego", host=conn["ssh"]["host"], port=conn["ssh"]["port"],
            user=conn["ssh"]["user"], identity="~/.ssh/id_ed25519", counts=counts,
            host_key_alias=alias))
    root = tmp_path / "t1"
    # upload pelo alias contado; download pelo alias do vínculo (fora da contagem)
    cfg = transport_config(
        root, device_id="trafego", data_directory=root / "mutagen-data",
        executable=mutagen_exe, ssh_path=SSH_DIR, ssh_home=pc.home_dirs.ssh_home,
        bindings=[BindingSpec("vm-t1", pc.work, root / "cache",
                              f"tsm-trafego:{conn['paths']['workspace']}",
                              f"{alias}:{conn['paths']['shared']}",
                              rules=ProjectRules.from_dict(conn["rules"]), project_id=PROJECT,
                              workspace_group=conn["workspace_group"])])

    def tsm(*args: str) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = cli_run(list(args), config=cfg, out=out, err=err)
        assert code == 0, out.getvalue() + err.getvalue()

    adapter = MutagenAdapter(mutagen_exe, SubprocessRunner(mutagen_env(
        root / "mutagen-data", ssh_path=SSH_DIR, ssh_home=pc.home_dirs.ssh_home)))
    try:
        tsm("up")
        tsm("flush", "--role", "upload")
        wait_until(counts.exists, 60, 0.5, "contador ativo")
        summary = traffic.measure_differential(pc.work, counts, lambda: tsm("flush", "--role", "upload"),
                                     size=TRAFFIC_BYTES)
    finally:
        cli_run(["teardown", "--stop-daemon"], config=cfg, out=io.StringIO(),
                err=io.StringIO())
        adapter.daemon_stop()
    out = Path(os.environ.get("TSM_TRAFFIC_OUT") or tmp_path / "traffic.json")
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print("\ntráfego diferencial no servidor:", json.dumps(summary, indent=1))
    assert summary["rewrite"]["median"] > summary["file_bytes"] * 0.9
    assert summary["middle_edit"]["median"] < summary["rewrite"]["median"]

    pc.tsm("up")
    wait_until(pc.connected, 300, 2, "sessões do dispositivo de tráfego de volta")
    start = time.monotonic()
    out_pub = pc.tsm("publish", BIG, SPELLS, "-m", "arquivo grande")[1]
    publish_s = round(time.monotonic() - start, 1)
    assert "publicado: r" in out_pub, out_pub
    start = time.monotonic()
    admin.tsm("pull", "--wait", "900")
    pull_s = round(time.monotonic() - start, 1)
    digest = hashlib.sha256((pc.work / BIG).read_bytes()).hexdigest()
    assert hashlib.sha256((admin.work / BIG).read_bytes()).hexdigest() == digest
    world["traffic"] = {**summary, "publish_s": publish_s, "pull_s": pull_s}
    print(f"\npublicação de {summary['file_bytes']} bytes: {publish_s} s; pull: {pull_s} s")


@load
def test_concurrent_logins_and_publications(target, box, pcs, tmp_path):
    """Logins, publicações e acessos simultâneos de dispositivos distintos, dentro do rate
    limit por IP: 8 logins (16 requisições de autenticação), 8 publicações e 24 ``GET /me``."""
    admin = pcs["admin"]
    client = ApiClient(target["api"], target["ca"])
    _auth_pause()
    devices: list[tuple[Device, dict]] = []
    for i in range(CONCURRENT):
        started = time.monotonic()
        inv = admin.json("admin", "invite", "create", "--project", PROJECT)
        world["codes"].append(inv["code"])
        dev = Device(client, SigningDevice(KEYGEN, tmp_path / f"carga{i}"), f"carga{i}")
        r = dev.register(inv["code"], display_name=f"Carga {i}")
        assert r.status == 201, r
        admin.tsm("admin", "requests", "approve", dev.device_id, "--fingerprint",
                  dev.fingerprint)
        assert dev.login().status == 200
        conn = dev.get(f"/connection/config?project={PROJECT}").body
        devices.append((dev, conn))
        time.sleep(max(0.0, PACE_S - (time.monotonic() - started)))
    head = devices[0][0].get(f"/projects/{PROJECT}").body["head"]
    bodies = []
    for i, (_, conn) in enumerate(devices):
        rel = f"data/conc/carga{i}.lua"
        data = f"valor_{i} = {i}"  # sem quebra de linha: o texto vai pelo argv do printf
        tree = conn["paths"]["workspace"]
        box.c.sh(f"mkdir -p {tree}/data/conc && printf %s {shlex.quote(data)} > {tree}/{rel}",
                 user=conn["ssh"]["user"])
        raw = data.encode()
        bodies.append({"idempotency_key": str(uuid.uuid4()), "base": {"commit": head["commit"]},
                       "rules_digest": conn["rules_digest"],
                       "changes": [{"path": rel, "op": "put", "size": len(raw),
                                    "sha256": hashlib.sha256(raw).hexdigest()}]})
    _auth_pause()
    since = box.host_now()
    barrier = threading.Barrier(CONCURRENT)
    results: list[dict] = [{} for _ in devices]

    def work(i: int) -> None:
        dev, conn = devices[i]
        res = results[i]
        try:
            barrier.wait(60)
            t0 = time.perf_counter()
            res["login"] = dev.login().status
            res["latency"] = time.perf_counter() - t0
            pub = dev.post(f"/projects/{PROJECT}/bindings/{conn['binding_id']}/publish",
                           bodies[i])
            res["publish"] = (pub.status, (pub.body or {}).get("status"))
            res["me"] = [dev.get("/me").status for _ in range(EXTRA_READS)]
        except Exception as exc:  # noqa: BLE001 - registrado e conferido depois da rajada
            res["error"] = repr(exc)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(CONCURRENT)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join(300)
    total = time.perf_counter() - t0

    assert not [r["error"] for r in results if "error" in r], results
    assert [r["login"] for r in results] == [200] * CONCURRENT, results
    assert [r["publish"] for r in results] == [(200, "published")] * CONCURRENT, results
    assert all(r["me"] == [200] * EXTRA_READS for r in results), results
    revs = devices[0][0].get(f"/projects/{PROJECT}/revisions?limit=50").body["revisions"]
    new = sorted(r["revision"] for r in revs if r["revision"] > head["revision"])
    assert new == list(range(head["revision"] + 1, head["revision"] + 1 + CONCURRENT)), new
    journal = box.journal(since)
    assert "database is locked" not in journal and "Traceback" not in journal, journal[-4000:]
    assert " status=429 " not in journal and " status=5" not in journal, journal[-4000:]
    assert "verify: ok" in box.cli("verify").stdout
    slowest = max(r["latency"] for r in results)
    world["concurrency"] = {"total_s": round(total, 2), "slowest_login_s": round(slowest, 2)}
    print(f"\nconcorrência: {CONCURRENT} logins, {CONCURRENT} publicações e "
          f"{CONCURRENT * EXTRA_READS} GET /me em {total:.2f} s; login mais lento "
          f"{slowest:.2f} s")
