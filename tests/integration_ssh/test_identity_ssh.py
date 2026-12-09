"""Identidade e contas SSH de dispositivo no contêiner ``linux/arm64`` (Ubuntu 24.04).

O Manager roda como ``tsm-manager`` com ``provisioner: sudo``: o helper root cria e desativa
as contas ``tsm-d-…`` chamado por ``sudo -n``, e o sshd só aceita o grupo ``tsm-devices``,
com a chave em ``/etc/tsm/authorized_keys/<conta>``. Os PCs são o ``tsm`` no Windows com
``<home>`` próprio (``ssh-keygen``, ``icacls``, HTTP e Mutagen reais), cada um falando com
a API por um relay só dele.

Os cenários seguem em ordem e dividem o estado (um Manager por módulo): cadastro pendente
sem acesso, aprovação e conexão, publicação, grupos e isolamento dos workspaces, limites do
sudo e do helper, recuperação, bloqueio, revogação com sessões ativas e a recusa do
``serve`` sem os grupos.
"""

from __future__ import annotations

import json
import re
import shlex
import time

import pytest

from tests.identity.conftest import acl_of
from tests.integration.conftest import wait_until
from tests.integration_ssh.conftest import API_PORT, HELPER, VENV
from tests.integration_ssh.device_box import (
    CONFIG,
    KEYS_DIR,
    SHARED,
    WORKSPACES,
    BoxManager,
    BoxPc,
    account_of,
    approve,
    bind,
    bootstrap_admin,
    enroll,
    reaches_gate,
)
from tsm_client.adapters.acl import current_user_sid
from tsm_client.cli import EXIT_IDENTITY, EXIT_REFUSED, EXIT_UNAVAILABLE

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

SPELLS = "data/scripts/spells.lua"
NESTED = "data/n1/n2/n3/n4/n5"
FAULT_SUDO = "/usr/local/bin/tsm-sudo-fault"
FAULT_MODE = "/run/tsm-fault"
world: dict = {}

# sudo de teste: repassa ao sudo real e injeta uma falha conforme /run/tsm-fault.
#   crash-after-inspect: encerra o processo que chamou (o Manager) depois do inspect-device
#   fail-disable:        disable-device falha com o código do helper para falha do sistema
FAULT_SCRIPT = """#!/bin/sh
mode=$(cat /run/tsm-fault 2>/dev/null || true)
verb="$3"
if [ "$mode" = "fail-disable" ] && [ "$verb" = "disable-device" ]; then
  echo '{"ok": false, "error": "system", "detail": "falha injetada"}'
  exit 4
fi
/usr/bin/sudo "$@"
rc=$?
if [ "$mode" = "crash-after-inspect" ] && [ "$verb" = "inspect-device" ]; then
  kill -KILL "$PPID"
fi
exit $rc
"""


@pytest.fixture(scope="module")
def box(mgr_container):
    b = BoxManager(mgr_container)
    b.prepare()
    b.start()
    world["serve_pid"] = b.pid()
    try:
        yield b
    finally:
        b.stop()
        mgr_container.reset()


@pytest.fixture(scope="module")
def pcs(box, tmp_path_factory, mutagen_exe, ssh_dir):
    base = tmp_path_factory.mktemp("box-pcs")
    made: dict[str, BoxPc] = {}

    def make(name: str, n: int) -> BoxPc:
        if name not in made:
            made[name] = BoxPc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir)
        return made[name]

    yield make
    for pc in made.values():
        pc.teardown()


def stat_line(box: BoxManager, path: str) -> str:
    return box.c.sh(f"stat -c '%U:%G %a' {shlex.quote(path)}").stdout.strip()


def verify_ok(box: BoxManager) -> None:
    out = box.cli("verify").stdout
    assert "verify: ok" in out, out


# ---------------------------------------------------------------- pendente e aprovação


def test_pending_device_has_no_ssh_access(box, pcs):
    admin, ana, beto = pcs("admin", 1), pcs("ana", 2), pcs("beto", 3)
    world["admin"] = bootstrap_admin(box, admin)
    assert admin.json("whoami")["session"]["scope"] == "full"
    for pc, name in ((ana, "Ana"), (beto, "Beto")):
        res = enroll(admin, pc, name)
        assert res["status"] == "pending"
        world[name.lower()] = res
        assert pc.json("whoami")["device"]["status"] == "pending"
        code, _, err = pc.tsm("bind", "--project", "demo", "--local", str(pc.work),
                              expect=None)
        assert code == EXIT_IDENTITY, err
        account = account_of(res["device_id"])
        state = box.account_state(account)
        assert not state["exists"] and not state["key"], state
        since = box.now()
        r = pc.ssh_as(account, "true")
        assert r.returncode == 255, r.stderr
        assert f"Invalid user {account}" in box.sshd_log(since)
    assert box.c.sh(f"ls -A {KEYS_DIR}").stdout.split() == [account_of(
        world["admin"]["device_id"])]


def test_approval_creates_the_account_and_the_device_connects(box, pcs):
    admin, ana, beto = pcs("admin", 1), pcs("ana", 2), pcs("beto", 3)
    code, _, err = admin.tsm("admin", "requests", "approve", world["ana"]["device_id"],
                             "--fingerprint", "SHA256:errado", expect=None)
    assert code == EXIT_REFUSED and "fingerprint_mismatch" in err
    since = box.now()
    for pc in (ana, beto):
        res = world[pc.root.name]
        approve(admin, res)
        account = account_of(res["device_id"])
        state = box.account_state(account)
        assert state["exists"] and state["key"] and not state["expired"], state
        assert state["groups"] == {account, "tsm-devices", "tsm-readers", "tsm-ws"}
        assert stat_line(box, f"/home/{account}") == f"{account}:{account} 700"
        assert stat_line(box, f"{WORKSPACES}/{account}") == f"{account}:tsm-manager 750"
        assert stat_line(box, f"{WORKSPACES}/{account}/tree") == f"{account}:tsm-ws 750"
        assert stat_line(box, f"{KEYS_DIR}/{account}") == "root:root 644"
    verify_ok(box)
    for pc in (ana, beto):
        b = bind(pc)
        assert b["transport"] == "ssh" and (pc.work / SPELLS).is_file()
        known = pc.home_dirs.known_hosts.read_text("utf-8").split()
        assert known == [f"tsm-{pc.binding_id}", *box.c.host_keys[0].split()[:2]]
    wait_until(lambda: ana.connected() and beto.connected(), 180, 1, "sessões conectadas")
    log = box.sshd_log(since)
    sid = current_user_sid()
    for pc in (ana, beto):
        # a chave sob a ACL do tsm é a que o ssh do Mutagen usa no login
        assert f"Accepted publickey for {pc.account} from" in log
        assert f"ED25519 {pc.fingerprint}" in log
        acl = acl_of(pc.home_dirs.key_path)
        assert acl["protected"] and [(x["sid"], x["type"]) for x in acl["rules"]] == [
            (sid, "Allow")]
        # a assinatura do tsm (OpenSSH do Git for Windows) foi aceita pelo ssh-keygen do Ubuntu
        scopes = {r["scope"] for r in box.rows(
            "SELECT scope FROM sessions WHERE device_id = ?", (pc.device_id,))}
        assert scopes == {"pending", "full"}
    assert "OpenSSH_9.6p1" in box.c.sh("ssh -V 2>&1").stdout
    refused = [f for f in box.audit("auth_refused") if f.get("device") in
               {ana.device_id, beto.device_id}]
    assert refused == []


def test_publish_and_pull_over_ssh(box, pcs):
    ana, beto = pcs("ana", 2), pcs("beto", 3)
    ana.edit(SPELLS, b"mana = 20", b"mana = 21")
    assert "publicado: r2" in ana.tsm("publish", SPELLS, "-m", "mana")[1]
    beto.tsm("pull", "--wait", "300")
    assert b"mana = 21" in (beto.work / SPELLS).read_bytes()
    verify_ok(box)


# ---------------------------------------------------------------- grupos e isolamento


def test_nested_entries_get_the_workspace_group_and_stay_isolated(box, pcs):
    ana, beto = pcs("ana", 2), pcs("beto", 3)
    path = ana.work
    for i, part in enumerate(NESTED.split("/")[1:], 1):
        path = path / part if i > 1 else ana.work / "data" / part
        path.mkdir(exist_ok=True)
        (path / f"f{i}.lua").write_bytes(f"return {i}\n".encode())
    ana.tsm("flush", "--role", "upload")
    tree = f"{WORKSPACES}/{ana.account}/tree"
    listing = box.c.sh(f"cd {tree} && find data/n1 -printf '%u %g %m %y %p\\n'").stdout
    entries = [line.split(" ", 4) for line in listing.splitlines()]
    assert len(entries) == 10, listing
    for owner, group, mode, kind, rel in entries:
        assert (owner, group) == (ana.account, "tsm-ws"), rel
        assert mode == ("750" if kind == "d" else "640"), rel
    deep = f"{NESTED}/f5.lua"
    assert box.c.sh(f"cat {tree}/{deep}", user="tsm-manager").stdout == "return 5\n"
    assert "publicado: r3" in ana.tsm("publish", deep, "-m", "aninhado")[1]
    assert box.pid() == world["serve_pid"]  # sem reinício do Manager
    # outro dispositivo, também em tsm-ws: pelo SSH, o gate recusa qualquer comando; como a
    # própria conta, as permissões UNIX barram a leitura
    assert reaches_gate(beto.ssh(f"ls {WORKSPACES}"))
    for cmd in (f"ls {WORKSPACES}", f"ls {WORKSPACES}/{ana.account}",
                f"cat {tree}/data/n1/f1.lua", f"touch {SHARED}/intruso"):
        r = box.as_account(beto.account, cmd)
        assert r.returncode != 0 and "Permission denied" in r.stderr, (cmd, r.stderr)
    assert box.as_account(beto.account, f"ls {WORKSPACES}/{beto.account}/tree").returncode == 0


def test_unreadable_workspace_file_is_refused_with_the_way_out(box, pcs, tmp_path):
    """Arquivo do workspace que o Manager não lê (gravado fora da sessão de upload do
    ``tsm``): a publicação é recusada com a ação, sem ``Traceback``; tirar o arquivo da pasta,
    ``tsm flush`` e devolvê-lo recria o arquivo com o grupo e o modo do workspace."""
    ana = pcs("ana", 2)
    rel = "data/scripts/fechado.lua"
    tree = f"{WORKSPACES}/{ana.account}/tree"
    (ana.work / rel).write_bytes(b"return 'fechado'\n")
    ana.tsm("flush", "--role", "upload")
    assert box.as_account(ana.account, f"chmod 0600 {tree}/{rel}").returncode == 0
    before = len(box.serve_log())
    _, _, err = ana.tsm("publish", rel, "-m", "fechado", expect=EXIT_REFUSED)
    assert "workspace_unreadable" in err and rel in err and "'tsm flush'" in err, err
    log = box.serve_log()[before:]
    assert "workspace_unreadable" in log and "Traceback" not in log, log
    aside = tmp_path / "fechado.lua"
    (ana.work / rel).replace(aside)
    ana.tsm("flush", "--role", "upload")
    aside.replace(ana.work / rel)
    assert "publicado: r4" in ana.tsm("publish", rel, "-m", "fechado")[1]
    assert stat_line(box, f"{tree}/{rel}") == f"{ana.account}:tsm-ws 640"
    verify_ok(box)


# ---------------------------------------------------------------- sudo e helper


MALICIOUS = [
    ["create-device", "tsm-d-0123456789ab;touch /tmp/pwned", "demo", "20001"],
    ["create-device", "../../etc", "demo", "20001"],
    ["create-device", "root", "demo", "20001"],
    ["create-device", "tsm-manager", "demo", "20001"],
    ["create-device", "tsm-d-0123456789ab", "$(touch /tmp/pwned)", "20001"],
    ["create-device", "tsm-d-0123456789ab", "demo", "19000"],
    ["create-disabled-device", "tsm-d-0123456789ab", "demo", "$(touch /tmp/pwned)"],
    ["disable-device", "root"],
    ["delete-device", "tsm-manager", "demo"],
    ["useradd", "x"],
]


def snapshot(box: BoxManager) -> str:
    return box.c.sh("cat /etc/passwd /etc/group /etc/shadow; "
                    "find /etc/tsm /srv/ts -printf '%p %u:%g %m %y\\n' | sort").stdout


def test_sudo_runs_only_the_helper(box, pcs):
    c = box.c
    listing = c.sh("sudo -n -l", user="tsm-manager").stdout
    # "User tsm-manager may run the following commands on <host>:" e um comando por linha
    after = listing.split("may run the following commands", 1)[1].split("\n", 1)[1]
    commands = [line.strip() for line in after.splitlines() if line.strip()]
    assert commands == [f"(root) NOPASSWD: {HELPER}"], listing
    for cmd in ("sudo -n /bin/sh -c id", f"sudo -n /usr/bin/python3 {HELPER} inspect-device "
                "tsm-d-0123456789ab demo", f"sudo -n env X=1 {HELPER}",
                f"sudo -n PYTHONPATH=/tmp {HELPER} inspect-device tsm-d-0123456789ab demo",
                f"sudo -n -E {HELPER}", f"sudo -n -u nobody {HELPER}"):
        r = c.sh(cmd, user="tsm-manager", check=False)
        assert r.returncode == 1 and "sudo:" in r.stderr, (cmd, r.stdout, r.stderr)
    before = snapshot(box)
    for argv in MALICIOUS:
        r = c.sh("sudo -n " + " ".join(shlex.quote(a) for a in (HELPER, *argv)),
                 user="tsm-manager", check=False, input="")
        assert r.returncode == 2 and json.loads(r.stdout)["error"] == "invalid", (argv, r.stdout)
    assert snapshot(box) == before
    assert c.sh("test -e /tmp/pwned", check=False).returncode == 1
    for path in (HELPER, "/etc/tsm/provision.json", "/etc/sudoers.d/tsm-provision", KEYS_DIR,
                 "/etc/tsm", "/etc/sudoers.d", "/srv/ts/etc", "/srv/ts/etc/manager.json",
                 "/srv/ts/ssh", "/srv/ts/ssh/ssh_host_ed25519_key", "/srv/ts"):
        assert c.sh(f"test -w {path}", user="tsm-manager", check=False).returncode == 1, path
    # conta de dispositivo: pelo SSH o gate recusa; como a conta, nem pelo sudo nem
    # executando o helper direto
    ana = pcs("ana", 2)
    assert reaches_gate(ana.ssh(f"sudo -n {HELPER} inspect-device {ana.account} demo"))
    r = box.as_account(ana.account, f"sudo -n {HELPER} inspect-device {ana.account} demo")
    assert r.returncode == 1 and "sudo:" in r.stderr, r.stderr
    r = box.as_account(ana.account, f"{HELPER} inspect-device {ana.account} demo")
    assert r.returncode == 4 and json.loads(r.stdout.splitlines()[-1])["error"] == "system"
    # o mesmo SudoProvisioner do Manager, como tsm-manager: o helper funciona, outro não
    script = (
        "from tsm_manager.provisioning.provisioner import SudoProvisioner, ProvisionError\n"
        f"print(SudoProvisioner().inspect_device({ana.account!r}, 'demo').exists)\n"
        "try:\n"
        f"    SudoProvisioner('/usr/bin/id').inspect_device({ana.account!r}, 'demo')\n"
        "except ProvisionError as exc:\n"
        "    print(exc.kind)\n")
    out = c.sh(f"{VENV}/python -c {shlex.quote(script)}", user="tsm-manager").stdout
    assert out.split() == ["True", "unavailable"], out


# ---------------------------------------------------------------- recuperação


def install_fault_sudo(box: BoxManager, mode: str = "") -> None:
    box.c.sh(f"cat > {FAULT_SUDO} && chown root:root {FAULT_SUDO} && chmod 0755 {FAULT_SUDO}",
             input=FAULT_SCRIPT)
    set_fault(box, mode)


def set_fault(box: BoxManager, mode: str) -> None:
    box.c.sh(f"printf %s {shlex.quote(mode)} > {FAULT_MODE} && chmod 0644 {FAULT_MODE}")


def test_recovery_after_crash_and_failed_revocation(box, pcs):
    admin, carla = pcs("admin", 1), pcs("carla", 6)
    install_fault_sudo(box)
    box.install_config(box.config(sudo=FAULT_SUDO))
    box.restart()
    try:
        res = enroll(admin, carla, "Carla")
        account = account_of(res["device_id"])
        # Manager morto entre o helper e a transação final da aprovação
        set_fault(box, "crash-after-inspect")
        code, _, err = admin.tsm("admin", "requests", "approve", res["device_id"],
                                 "--fingerprint", res["fingerprint"], expect=None)
        assert code == EXIT_UNAVAILABLE, err
        wait_until(lambda: box.pid() is None, 30, 0.5, "serve encerrado")
        assert box.device(res["device_id"])["status"] == "provisioning"
        assert box.ops(res["device_id"]) == [{"action": "create", "status": "pending",
                                              "error": None}]
        state = box.account_state(account)
        assert state["exists"] and state["key"] and not state["expired"], state
        set_fault(box, "")
        box.start()  # o serve roda o recover antes de abrir a porta
        assert box.device(res["device_id"])["status"] == "active"
        assert box.ops(res["device_id"])[-1]["status"] == "done"
        assert box.rows("SELECT id FROM workspace_bindings WHERE device_id = ?",
                        (res["device_id"],))
        assert carla.json("whoami")["session"]["scope"] == "full"
        verify_ok(box)
        # revogação com o helper falhando: a API já recusa, o SSH fica pendente
        set_fault(box, "fail-disable")
        code, out, err = admin.tsm("admin", "devices", "revoke", res["device_id"])
        assert "SSH: pending" in out, out + err
        listed = [d for d in admin.json("admin", "devices", "list")
                  if d["id"] == res["device_id"]]
        assert listed[0]["ssh_revocation_pending"], listed
        assert carla.tsm("whoami", expect=None)[0] == EXIT_IDENTITY
        state = box.account_state(account)
        assert state["key"] and not state["expired"], state
        set_fault(box, "")
        box.cli("recover")
        assert box.ops(res["device_id"])[-1] == {"action": "disable", "status": "done",
                                                 "error": None}
        state = box.account_state(account)
        assert not state["key"] and state["expired"] and state["processes"] == 0, state
        verify_ok(box)
    finally:
        set_fault(box, "")
        box.install_config(box.config())
        box.restart()
        box.c.sh(f"rm -f {FAULT_SUDO} {FAULT_MODE}")
        world["serve_pid"] = box.pid()


# ---------------------------------------------------------------- bloqueio


def test_block_and_unblock_all_devices_of_the_user(box, pcs):
    admin, ana = pcs("admin", 1), pcs("ana", 2)
    ana2, ana3 = pcs("ana2", 4), pcs("ana3", 5)
    user = world["ana"]["user_id"]
    for pc in (ana2, ana3):
        res = enroll(admin, pc, "Ana", for_user=user)
        approve(admin, res)
        bind(pc)
    admin.tsm("admin", "devices", "revoke", ana3.device_id)
    assert ana3.ssh("true").returncode == 255
    for pc in (ana, ana2):
        assert reaches_gate(pc.ssh("true"))
    admin.tsm("admin", "users", "block", user)
    for pc in (ana, ana2):
        state = box.account_state(pc.account)
        assert not state["key"] and state["expired"] and state["processes"] == 0, state
        assert pc.ssh("true").returncode == 255
        assert pc.tsm("whoami", expect=None)[0] == EXIT_IDENTITY
    admin.tsm("admin", "users", "unblock", user)
    for pc in (ana, ana2):
        assert reaches_gate(pc.ssh("true"))
        assert pc.json("whoami")["session"]["scope"] == "full"
    start = time.monotonic()
    wait_until(ana.connected, 180, 2, "Mutagen de volta depois do desbloqueio")
    world["reconnect_s"] = round(time.monotonic() - start, 1)
    print(f"\nMutagen reconectou {world['reconnect_s']} s depois do desbloqueio")
    state = box.account_state(ana3.account)
    assert not state["key"] and state["expired"], state
    assert ana3.ssh("true").returncode == 255
    assert ana3.tsm("whoami", expect=None)[0] == EXIT_IDENTITY
    verify_ok(box)


# ---------------------------------------------------------------- revogação


def test_revocation_stops_sessions_and_blocks_reconnection(box, pcs):
    admin, beto = pcs("admin", 1), pcs("beto", 3)
    wait_until(beto.connected, 120, 1, "sessões de Beto conectadas")
    assert box.account_state(beto.account)["processes"] > 0
    tree = f"{WORKSPACES}/{beto.account}/tree"
    before = box.manifest(tree)
    since = box.now()
    out = admin.tsm("admin", "devices", "revoke", beto.device_id)[1]
    assert "SSH: done" in out, out
    state = box.account_state(beto.account)
    assert (state["key"], state["expired"], state["processes"]) == (False, True, 0), state
    beto.edit(SPELLS, b"level = 15", b"level = 99")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        assert box.account_state(beto.account)["processes"] == 0
        assert box.manifest(tree) == before
        assert not beto.connected()
        time.sleep(5)
    assert beto.ssh("true").returncode == 255
    assert beto.tsm("whoami", expect=None)[0] == EXIT_IDENTITY
    assert beto.tsm("history", expect=None)[0] == EXIT_IDENTITY
    log = box.sshd_log(since)
    attempts = [line for line in log.splitlines() if beto.account in line]
    assert any("Failed publickey" in line or "Connection closed by authenticating user"
               in line for line in attempts), attempts
    assert not any("Accepted publickey" in line for line in attempts)
    print(f"\nsshd: {len(attempts)} linhas da conta revogada em 60 s")
    code, out, err = beto.tsm("status", expect=None)
    print(f"tsm status do revogado: código {code}\n{out}{err}")
    world["status_after_revoke"] = (code, out, err)
    # as sessões locais continuam listadas, com o aviso de identidade e o código 6
    assert code == EXIT_IDENTITY, (out, err)
    assert len(re.findall(r"^tsm-\S+-(?:up|down) ", out, re.M)) == 2, out
    assert "Manager em identidade recusada" in out and "identidade recusada" in err


def test_expired_account_refuses_even_with_the_key(box, pcs):
    """As duas barreiras da revogação, cada uma sozinha: expiração e chave."""
    beto = pcs("beto", 3)
    account = beto.account
    key = " ".join(beto.home_dirs.pub_path.read_text("utf-8").split()[:2])
    c = box.c
    c.sh(f"cat > {KEYS_DIR}/{account} && chmod 0644 {KEYS_DIR}/{account}", input=key + "\n")
    try:
        since = box.now()
        r = beto.ssh("true")
        assert r.returncode == 255 and "account has expired" in r.stderr, r.stderr
        log = box.sshd_log(since)
        assert f"Access denied for user {account} by PAM account configuration" in log, log
    finally:
        c.sh(f"rm -f {KEYS_DIR}/{account}")
    c.sh(f"usermod -e '' {account}")
    try:
        since = box.now()
        assert beto.ssh("true").returncode == 255
        assert f"Accepted publickey for {account}" not in box.sshd_log(since)
    finally:
        c.sh(f"usermod -e 1 {account}")
    verify_ok(box)


# ---------------------------------------------------------------- grupos do Manager


def test_serve_refuses_to_start_without_the_groups(box):
    c = box.c
    box.stop()
    try:
        for group in ("tsm-ws", "tsm-readers"):
            c.sh(f"gpasswd -d tsm-manager {group}")
            try:
                r = c.sh(f"{VENV}/tsm-manager serve --config {CONFIG} --port {API_PORT}",
                         user="tsm-manager", check=False, timeout=300)
                assert r.returncode == 1, r.stdout + r.stderr
                assert group in r.stderr and "usermod -aG" in r.stderr, r.stderr
                assert box.health() is None
            finally:
                c.sh(f"gpasswd -a tsm-manager {group}")
        assert set(c.sh("id -nG tsm-manager").stdout.split()) == {
            "tsm-manager", "tsm-readers", "tsm-ws"}
    finally:
        box.start()
    assert box.health()["ok"] is True


def test_nothing_left_outside_the_device_accounts(box, pcs):
    """As contas criadas pelo Manager são só as ``tsm-d-`` dos dispositivos aprovados."""
    accounts = set(box.c.sh("getent passwd | cut -d: -f1 | grep '^tsm-d-' || true"
                            ).stdout.split())
    expected = {account_of(world[k]["device_id"]) for k in ("admin", "ana", "beto")}
    expected |= {pcs(n, i).account for n, i in (("ana2", 4), ("ana3", 5), ("carla", 6))}
    assert accounts == expected
