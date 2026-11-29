"""Reconciliação das contas com o Manager como processo (``LocalProvisioner``, Windows).

Um banco anterior ao UID fixo (só as migrations 0001 e 0002), com dispositivos nos estados
que a reconciliação reconstrói, passa pelo caminho de uma atualização: ``migrate`` aplica a
0003 (com backup), ``reconcile`` atribui os UIDs em ordem de criação e reconstrói as contas,
``verify`` confere. Depois, as contas locais são apagadas (como numa recriação do contêiner)
e a reconciliação as devolve com os mesmos UIDs; a seguinte só confere.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import FIXTURES
from tests.manager.conftest import DEMO
from tsm_manager.db import Database, upgrade
from tsm_manager.db.migrate import packaged_migrations

pytestmark = pytest.mark.integration

KEYS = json.loads((FIXTURES / "sshkeys" / "vectors.json").read_text("utf-8"))["ed25519"]
T = "2026-11-20T10:00:0{}.000000Z"
# (id, usuário, estado do usuário, estado do dispositivo, chave, operações concluídas)
DEVICES = [
    ("d-adm", "adm", "active", "active", 0, ["create"]),
    ("d-ana", "ana", "active", "active", 1, ["create"]),
    ("d-bia", "bia", "active", "revoked", 2, ["create", "disable"]),
    ("d-caio", "caio", "blocked", "active", None, ["create", "disable"]),
    ("d-duda", "duda", "active", "revoked", None, ["create", "disable", "delete"]),
]


def account(did: str) -> str:
    return "tsm-d-" + did.encode().hex().ljust(12, "0")[:12]


@pytest.fixture
def mgr(tmp_path: Path):
    root = tmp_path / "srv"
    cfg = tmp_path / "manager.json"
    cfg.write_text(json.dumps({
        "version": 2, "root": str(root), "shared_group": "tsm-readers",
        "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
        "projects": [{"id": "demo"}],
    }), encoding="utf-8")

    def run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
        r = subprocess.run([sys.executable, "-m", "tsm_manager", *args, "--config", str(cfg)],
                           capture_output=True, text=True, encoding="utf-8", timeout=300)
        assert r.returncode in ok, f"{args}: {r.returncode}\n{r.stdout}{r.stderr}"
        return r.stdout

    run.root = root  # type: ignore[attr-defined]
    return run


def seed_old_database(root: Path) -> None:
    """Banco na versão 2, como o Manager anterior ao UID fixo o deixava."""
    db = Database(root / "manager" / "manager.db")
    try:
        upgrade(db, migrations=packaged_migrations()[:2])
        with db.transaction() as conn:
            for n, (did, uid, ustatus, dstatus, key, done) in enumerate(DEVICES):
                at = T.format(n)
                conn.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                             (uid, uid.capitalize(), "admin" if uid == "adm" else "developer",
                              ustatus, at, at))
                conn.execute("INSERT INTO invites (id, code_sha256, kind, role, project_id, "
                             "created_at, expires_at, used_at) VALUES (?, ?, 'new_user', "
                             "'developer', 'demo', ?, ?, ?)", (f"i-{did}", f"h-{did}", at, at,
                                                               at))
                line = " ".join(KEYS[key]["line"].split()[:2]) if key is not None else "k"
                fp = KEYS[key]["fingerprint"] if key is not None else f"SHA256:{did}"
                conn.execute("INSERT INTO devices (id, user_id, name, public_key, fingerprint, "
                             "status, ssh_account, invite_id, created_at) VALUES "
                             "(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (did, uid, f"pc-{uid}", line, fp, dstatus, account(did),
                              f"i-{did}", at))
                for action in done:
                    conn.execute("INSERT INTO provisioning_ops (device_id, action, status, "
                                 "created_at, finished_at) VALUES (?, ?, 'done', ?, ?)",
                                 (did, action, at, at))
                if dstatus == "active":
                    conn.execute("INSERT INTO workspace_bindings VALUES (?, 'demo', ?, ?, ?)",
                                 (f"b-{did}", did, account(did), at))
    finally:
        db.close()


def local_accounts(root: Path) -> dict[str, dict]:
    states = root / "manager" / "local-accounts"
    return {p.stem: json.loads(p.read_text("utf-8")) for p in sorted(states.glob("*.json"))}


def test_upgrade_assigns_uids_and_recreation_restores_the_accounts(mgr):
    root = mgr.root
    seed_old_database(root)
    out = mgr("migrate")
    assert "aplicada: 0003" in out
    assert list((root / "manager" / "backups").glob("manager-v0002-*.db"))
    mgr("init-project", "--project", "demo", "--from", str(DEMO))
    # antes da reconciliação, o verify aponta as contas que faltam
    problems = mgr("verify", ok=(3,))
    assert "sem UID; rode reconcile" in problems

    out = mgr("reconcile")
    expected_uids = {"d-adm": 20000, "d-ana": 20001, "d-bia": 20002, "d-caio": 20003}
    for did, uid in expected_uids.items():
        assert f"reconcile: UID {uid} atribuído ao dispositivo {did} ({account(did)})" in out
    assert "d-duda" not in out.split("reconcile: dispositivo")[0]  # expurgado: sem UID
    states = local_accounts(root)
    assert {name: s["uid"] for name, s in states.items()} == {
        account(did): uid for did, uid in expected_uids.items()}
    assert states[account("d-ana")]["expired"] is False
    assert states[account("d-bia")]["key"] is None and states[account("d-bia")]["expired"]
    assert states[account("d-caio")]["expired"] is True
    assert "verify: ok" in mgr("verify")

    shutil.rmtree(root / "manager" / "local-accounts")  # contêiner recriado
    out = mgr("reconcile")
    assert "atribuído" not in out
    assert out.count("conta criada") == 2 and out.count("conta desativada criada") == 2
    assert "expurgo conferido" in out
    assert local_accounts(root) == states
    assert "verify: ok" in mgr("verify")
    again = mgr("reconcile")
    assert "criada" not in again
    assert again.splitlines()[-1] == "reconcile: ok (5 conferido(s), 0 ignorado(s))"


def test_reconcile_refuses_a_divergent_uid(mgr):
    root = mgr.root
    seed_old_database(root)
    mgr("migrate")
    mgr("init-project", "--project", "demo", "--from", str(DEMO))
    mgr("reconcile")
    states = root / "manager" / "local-accounts"
    # outra conta local passa a ocupar o UID da Ana
    (states / "tsm-d-ffffffffffff.json").write_text(json.dumps(
        {"project": "demo", "uid": 20001, "key": None, "expired": True}), encoding="utf-8")
    (states / f"{account('d-ana')}.json").unlink()
    out = mgr("reconcile", ok=(3,))
    assert (f"reconcile: dispositivo d-ana ({account('d-ana')}, UID 20001): recusado: "
            "conflict: UID 20001 pertence a outra conta (tsm-d-ffffffffffff)") in out
    assert out.splitlines()[-1] == ("reconcile: 1 dispositivo(s) recusado(s); nada divergente "
                                    "foi corrigido")
    assert not (states / f"{account('d-ana')}.json").exists()
