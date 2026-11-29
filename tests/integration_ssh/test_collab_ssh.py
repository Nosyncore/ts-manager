"""Manager e colaboração no contêiner ``linux/arm64``.

O Manager roda **dentro** do contêiner como ``tsm-manager`` (Python 3.12 e Git 2.43 do
Ubuntu 24.04), com a config ``version: 2``. A API escuta só em ``127.0.0.1`` do contêiner;
relays ``socat`` de teste a expõem no loopback do host.

A colaboração usa identidade real: o admin aprova pelo ``tsm``, o helper cria as contas
``tsm-d-…`` sob ``sudo`` e os PCs publicam e recebem pelo Mutagen sobre SSH com essas
contas. O tráfego diferencial é só do transporte (sem Manager) e roda no contêiner ``sshd``,
com as contas de dispositivo antigas.
"""

from __future__ import annotations

import io
import json
import os
import random
import shutil
import statistics
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tests.integration.conftest import pc_config, wait_until
from tests.integration_ssh.conftest import (
    API_PORT,
    DEVS,
    REMOTE_PROJECT,
    VENV,
    MgrContainer,
    docker,
    make_ssh_home,
)
from tests.integration_ssh.device_box import (
    SHARED,
    BoxManager,
    BoxPc,
    approve,
    bind,
    bootstrap_admin,
    enroll,
    reaches_gate,
)
from tsm_client.adapters.mutagen import MutagenAdapter, SubprocessRunner, mutagen_env
from tsm_client.cli import run as cli_run
from tsm_client.rules import ProjectRules

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(1800)]

SPELLS = "data/scripts/spells.lua"
CREATURES = "data/scripts/creatures.lua"
DEMO = REPO_ROOT / "examples" / "demo-project"
CONFIG = "/srv/ts/etc/manager.json"


def manager_config() -> dict:
    """Manager local no contêiner: sem contas de dispositivo (``provisioner: local``)."""
    return {
        "version": 2, "root": "/srv/ts", "shared_group": "tsm-readers",
        "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
        "projects": [{"id": "demo"}],
    }


def install_config(c: MgrContainer, data: dict) -> None:
    c.sh(f"cat > {CONFIG} && chgrp tsm-manager {CONFIG} && chmod 0640 {CONFIG}",
         input=json.dumps(data))


def health(c: MgrContainer) -> dict:
    with urllib.request.urlopen(f"http://127.0.0.1:{c.api_port}/health", timeout=2) as r:
        return json.loads(r.read())


def stop_manager(c: MgrContainer) -> None:
    c.sh("pkill -u tsm-manager -f 'tsm-manager serve' || true")


# ----------------------------------------------------------------


def test_manager_v2_in_container(mgr_container):
    """``migrate``, ``init-project`` e ``serve`` como ``tsm-manager``, com os grupos reais."""
    c = mgr_container
    c.reset()  # /srv/ts vazio: o init-project cria o projeto, e o shared nasce do r1
    shared = f"{REMOTE_PROJECT}/shared"
    # a config da identidade de teste é recusada, com a orientação de migração
    install_config(c, {"version": 1, "root": "/srv/ts", "identities": [],
                       "projects": [{"id": "demo", "bindings": []}]})
    old = c.manager("migrate", "--config", CONFIG, check=False)
    assert old.returncode == 2 and "não é mais aceita" in old.stderr, old.stderr
    install_config(c, manager_config())
    groups = c.sh("id -nG tsm-manager").stdout.split()
    assert {"tsm-readers", "tsm-ws"} <= set(groups), groups
    c.manager("migrate", "--config", CONFIG)
    c.manager("init-project", "--config", CONFIG, "--project", "demo", "--from", "/opt/demo")
    docker("exec", "-d", "-u", "tsm-manager", c.name, f"{VENV}/tsm-manager", "serve",
           "--config", CONFIG, "--port", str(API_PORT))
    try:
        wait_until(lambda: health(c)["ok"] is True, 120, 0.5, "Manager no contêiner")
        assert health(c)["server_id"]
        stat = c.sh(f"cd {shared} && find . -mindepth 1 -exec stat -c '%a %U %G %n' {{}} +"
                    ).stdout.splitlines()
        entries = {line.split(" ", 3)[3]: line.split(" ", 3)[:3] for line in stat}
        assert "./.tsm/revision.json" in entries and f"./{SPELLS}" in entries
        for path, (mode, owner, group) in entries.items():
            assert owner == "tsm-manager" and group == "tsm-readers", (path, owner, group)
            is_dir = c.sh(f"test -d '{shared}/{path}' && echo d || echo f").stdout.strip()
            assert mode == ("2750" if is_dir == "d" else "640"), (path, mode)
        r = c.sh(f"touch {shared}/intruso 2>&1; echo rc=$?", user="nobody", check=False)
        assert "rc=0" not in r.stdout  # outras contas não escrevem no shared
        assert "verify: ok" in c.manager("verify", "--config", CONFIG).stdout
        assert c.sh(f"{VENV}/python -c 'import sys; print(sys.version_info[:2])'"
                    ).stdout.strip() == "(3, 12)"
    finally:
        stop_manager(c)


# ---------------------------------------------------------------- colaboração pelo SSH


@pytest.fixture(scope="module")
def ssh_collab(mgr_container, tmp_path_factory, mutagen_exe, ssh_dir):
    """Admin, A e B aprovados pelo ``tsm``, com contas ``tsm-d-…`` e o ``bind`` feito."""
    box = BoxManager(mgr_container)
    box.prepare()
    box.start()
    base = tmp_path_factory.mktemp("collab-ssh")
    pcs = [BoxPc(base / name, n, box, mutagen_exe=mutagen_exe, ssh_dir=ssh_dir)
           for name, n in (("admin", 1), ("pcA", 2), ("pcB", 3))]
    admin, a, b = pcs
    try:
        bootstrap_admin(box, admin)
        for pc, name in ((a, "Dev A"), (b, "Dev B")):
            approve(admin, enroll(admin, pc, name))
            bind(pc)
        yield box, a, b
    finally:
        for pc in pcs:
            pc.teardown()
        box.stop()
        mgr_container.reset()


def head_revision(pc: BoxPc) -> int:
    return int(pc.json("history")[0]["revision"])


def test_publish_merge_conflict_over_ssh(ssh_collab):
    """Dois dispositivos aprovados publicam pelo Mutagen sobre SSH: arquivos distintos
    mesclam, a mesma linha bloqueia sem tocar a pasta e a resolução explícita publica."""
    box, a, b = ssh_collab
    r = head_revision(a)
    a.edit(SPELLS, b"mana = 20", b"mana = 21")
    b.edit(CREATURES, b"health = 20", b"health = 22")
    assert f"publicado: r{r + 1}" in a.tsm("publish", SPELLS)[1]
    assert f"publicado: r{r + 2}" in b.tsm("publish", CREATURES)[1]
    a.tsm("pull", "--wait", "300")
    b.tsm("pull", "--wait", "300")
    for pc in (a, b):
        assert b"mana = 21" in (pc.work / SPELLS).read_bytes()
        assert b"health = 22" in (pc.work / CREATURES).read_bytes()
    # mesma linha → bloqueado, pasta intacta, resolução explícita
    a.edit(SPELLS, b"level = 15", b"level = 16")
    b.edit(SPELLS, b"level = 15", b"level = 17")
    a.tsm("publish", SPELLS)
    before = (b.work / SPELLS).read_bytes()
    assert "conflito (content)" in b.tsm("publish", SPELLS, expect=4)[2]
    assert (b.work / SPELLS).read_bytes() == before
    b.tsm("pull", "--wait", "300", "--resolve", f"{SPELLS}=ours")
    assert f"publicado: r{r + 4}" in b.tsm("publish", SPELLS)[1]
    a.tsm("pull", "--wait", "300")
    assert b"level = 17" in (a.work / SPELLS).read_bytes()
    assert "verify: ok" in box.cli("verify").stdout


def test_shared_permissions_and_no_halt(ssh_collab):
    """Exclusão em massa confirmada, shared ``tsm-manager:tsm-readers`` (``2750``/``0640``)
    escrito pelo Manager e nenhuma sessão de download parada por salvaguarda."""
    box, a, b = ssh_collab
    r = head_revision(a)
    (a.work / "data" / "new").mkdir(parents=True)
    (a.work / "data" / "new" / "x.lua").write_bytes(b"return 'x'\n")
    for rel in ("README.md", SPELLS, CREATURES):
        (a.work / rel).unlink()
    a.tsm("publish", "--all", expect=3)  # 3 de 4 arquivos: exclusão em massa
    assert f"publicado: r{r + 1}" in a.tsm("publish", "--all", "--confirm-deletions")[1]
    stat = box.c.sh(f"cd {SHARED} && find . -mindepth 1 -exec stat -c '%a %U %G %n' {{}} +"
                    ).stdout.splitlines()
    entries = {line.split(" ", 3)[3]: line.split(" ", 3)[:3] for line in stat}
    for path, (mode, owner, group) in entries.items():
        assert owner == "tsm-manager" and group == "tsm-readers", (path, owner, group)
        is_dir = box.c.sh(f"test -d '{SHARED}/{path}' && echo d || echo f").stdout.strip()
        assert mode == ("2750" if is_dir == "d" else "640"), (path, mode)
    assert "./.tsm/revision.json" in entries and "./data/new/x.lua" in entries
    assert "./data/scripts/spells.lua" not in entries
    # o dispositivo continua sem escrever no shared: pelo SSH o gate recusa o comando, e a
    # própria conta não tem permissão de escrita
    assert reaches_gate(a.ssh(f"touch {SHARED}/intruso"))
    touch = box.as_account(a.account, f"touch {SHARED}/intruso")
    assert touch.returncode != 0 and "Permission denied" in touch.stderr, touch.stderr
    # nenhuma sessão de download parou por salvaguarda; B converge
    b.tsm("pull", "--wait", "300", "--confirm-deletions")
    assert not (b.work / SPELLS).exists() and (b.work / "data/new/x.lua").exists()
    for pc in (a, b):
        download = pc.sessions()["download"]
        assert not download.raw_status.startswith("halted"), download.raw_status
    assert "verify: ok" in box.cli("verify").stdout


# ----------------------------------------------------------------


def test_merge_tree_on_container_git(mgr_container):
    """Merge por caminho no Git do Ubuntu 24.04.

    O ``git merge-tree`` do Git 2.43 infere renomeações mesmo com ``merge.renames=false``
    (registrado abaixo como evidência). O merge por caminho do Manager não infere:
    renomeação = exclusão + criação, e os tipos de conflito são os mesmos do Git 2.53.
    """
    script = r'''
import tempfile, pathlib
from tsm_manager.adapters.git import Git, Author
d = pathlib.Path(tempfile.mkdtemp())
g = Git(d / "r.git"); g.init_bare(); g.check_version()
au = Author("t", "t@t")
def commit(files, parents):
    blobs = {p: g.hash_bytes(c) for p, c in files.items()}
    return g.commit_tree(g.build_tree(None, blobs), parents, "m\n", au)
base = commit({"old.txt": b"1\n2\n3\n4\n5\n6\n", "f.txt": b"a\nb\nc\n", "b.bin": b"\0a"}, [])
ours = commit({"new.txt": b"1\n2\n3\n4\n5\n6\n", "f.txt": b"A\nb\nc\n", "b.bin": b"\0b"},
              [base])
theirs = commit({"old.txt": b"1\n2\n3\n4\n5\nX\n", "f.txt": b"Z\nb\nc\n", "b.bin": b"\0c"},
                [base])
r = g.merge_trees(base, ours, theirs)
raw = g.run("merge-tree", "--write-tree", "--name-only", f"--merge-base={base}", ours, theirs,
            ok_codes=(0, 1)).stdout.decode()
print(g.version())
print(sorted((c.path, c.kind) for c in r.conflicts))
print("old.txt" in raw.split("\n\n")[0].splitlines()[1:])
crlf = "﻿-- t\r\na = 1\r\nb = 2\r\nc = 3\r\nd = 4\r\n".encode()
n, merged = g.merge_file(crlf.replace(b"a = 1", b"a = 10"), crlf,
                         crlf.replace(b"d = 4", b"d = 40"))
print(n == 0 and merged == crlf.replace(b"a = 1", b"a = 10").replace(b"d = 4", b"d = 40"))
'''
    out = mgr_container.sh(f"{VENV}/python -", user="tsm-manager", input=script).stdout
    version_line, conflicts_line, raw_line, crlf_line = out.strip().splitlines()
    assert version_line.startswith("(2, 43")
    assert conflicts_line == ("[('b.bin', 'binary'), ('f.txt', 'content'), "
                              "('old.txt', 'delete_modify')]")
    assert crlf_line == "True"  # no Linux: bytes (CRLF, BOM) preservados no merge
    print(f"\nG1: merge-tree do Git 2.43 marca old.txt como conflito? {raw_line}")


# ----------------------------------------------------------------


def _counter_config(alias: str, user: str, port: int, key_name: str, counts: Path) -> str:
    proxy = Path(REPO_ROOT / "tests" / "fixtures" / "traffic" / "count_proxy.py").as_posix()
    python = Path(sys.executable).as_posix()
    return f"""Host {alias}
  HostName 127.0.0.1
  Port {port}
  User {user}
  ProxyCommand "{python}" "{proxy}" %h %p "{counts.as_posix()}"
  IdentityFile ~/.ssh/{key_name}
  IdentitiesOnly yes
  UserKnownHostsFile ~/.ssh/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  BatchMode yes
  PreferredAuthentications publickey
  ClearAllForwardings yes
  RequestTTY no
"""


def _total(counts: Path) -> int:
    # o proxy troca o arquivo com os.replace; no Windows a leitura pode cair na troca
    deadline = time.monotonic() + 2
    while True:
        try:
            data = json.loads(counts.read_text("utf-8"))
            return int(data["sent"]) + int(data["received"])
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def _stable_total(counts: Path, quiet: float = 1.5, timeout: float = 120) -> int:
    deadline = time.monotonic() + timeout
    last, since = _total(counts), time.monotonic()
    while time.monotonic() < deadline:
        time.sleep(0.25)
        cur = _total(counts)
        if cur != last:
            last, since = cur, time.monotonic()
        elif time.monotonic() - since >= quiet:
            return cur
    return last


def test_differential_traffic(tmp_path, sshd, mutagen_exe, ssh_dir):
    """Transporte puro (sem Manager), com as contas de dispositivo antigas do contêiner sshd."""
    c = sshd
    c.setup("restore-host-keys")
    c.setup("reset")
    user, dev, alias = DEVS["pcA"]
    root = tmp_path / "pcA"
    work = root / "work"
    shutil.copytree(DEMO, work)
    home = make_ssh_home(root / "ssh-home", c, ssh_dir, user=user, alias=alias)
    counts = tmp_path / "counts.json"
    key_name = f"id_ed25519_{user.replace('-', '_')}"
    with open(home / ".ssh" / "config", "a", encoding="utf-8") as fh:
        fh.write("\n" + _counter_config("tsm-traffic-a", user, c.port, key_name, counts))
    # upload pelo alias contado; download pelo alias normal (fora da contagem)
    cfg = pc_config(root, exe=mutagen_exe, binding="demo-pca",
                    workspace=f"tsm-traffic-a:{REMOTE_PROJECT}/workspaces/{dev}",
                    shared=f"{alias}:{REMOTE_PROJECT}/shared", rules=ProjectRules(),
                    ssh_path=ssh_dir, ssh_home=home)
    rng = random.Random(20261126)
    size = 50 * 1024 * 1024
    big = work / "data" / "big.bin"
    big.write_bytes(rng.randbytes(size))

    def tsm(*args: str) -> str:
        out, err = io.StringIO(), io.StringIO()
        code = cli_run(list(args), config=cfg, out=out, err=err)
        assert code == 0, out.getvalue() + err.getvalue()
        return out.getvalue()

    env = mutagen_env(root / "mutagen-data", ssh_path=ssh_dir, ssh_home=home)
    adapter = MutagenAdapter(mutagen_exe, SubprocessRunner(env))
    try:
        tsm("up")
        tsm("flush", "--role", "upload")
        wait_until(lambda: counts.exists(), 60, 0.5, "contador ativo")
        _stable_total(counts)
        # repouso: keepalives (ServerAliveInterval=10) para descontar
        t0, idle0 = time.monotonic(), _total(counts)
        time.sleep(12)
        idle_rate = (_total(counts) - idle0) / (time.monotonic() - t0)

        def measure(action) -> int:
            start_t = time.monotonic()
            start = _stable_total(counts)
            action()
            tsm("flush", "--role", "upload")
            end = _stable_total(counts)
            return max(0, int(end - start - idle_rate * (time.monotonic() - start_t)))

        def t1a():
            with open(big, "r+b") as fh:
                fh.seek(size // 2)
                fh.write(rng.randbytes(16))

        def t1b():
            with open(big, "ab") as fh:
                fh.write(rng.randbytes(1024 * 1024))

        def t1c():
            p = work / SPELLS
            data = p.read_bytes()
            old, new = (b"level = 8,", b"level = 7,") if b"level = 8," in data else (
                b"level = 7,", b"level = 8,")
            p.write_bytes(data.replace(old, new, 1))

        def t1d():
            big.write_bytes(rng.randbytes(size))

        results: dict[str, list[int]] = {k: [] for k in ("T1a", "T1b", "T1c", "T1d")}
        for _ in range(3):
            results["T1a"].append(measure(t1a))
            results["T1b"].append(measure(t1b))
            results["T1c"].append(measure(t1c))
        for _ in range(3):
            results["T1d"].append(measure(t1d))
            size = big.stat().st_size
        summary = {
            "file_bytes": size, "idle_bytes_per_s": round(idle_rate, 1),
            "spells_bytes": (work / SPELLS).stat().st_size,
            **{k: {"runs": v, "median": int(statistics.median(v))} for k, v in results.items()},
        }
        out = Path(os.environ.get("TSM_TRAFFIC_OUT", tmp_path / "traffic.json"))
        out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
        print("\nT1:", json.dumps(summary, indent=1))
        # T1d é a linha de base (arquivo inteiro); T1a precisa ser muito menor
        assert summary["T1d"]["median"] > size * 0.9
        assert summary["T1a"]["median"] < summary["T1d"]["median"]
    finally:
        tsm_out = io.StringIO()
        cli_run(["teardown", "--stop-daemon"], config=cfg, out=tsm_out, err=tsm_out)
        adapter.daemon_stop()
