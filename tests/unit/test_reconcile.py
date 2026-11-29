"""Reconciliação das contas a partir do banco, com o ``LocalProvisioner`` real em ``tmp_path``.

"Recriar o contêiner" aqui é apagar o estado das contas locais (``manager/local-accounts``):
as contas somem, o banco e os workspaces ficam, como no volume ``/srv/ts``.
"""

from __future__ import annotations

import io
import json
import shutil

import pytest

from tests.unit.identity_fakes import audit_events, seed_user
from tests.unit.test_provisioning_service import (
    ADMIN,
    OPERATOR,
    Flaky,
    approved,
    device,
    pending,
    state,
)
from tsm_manager.cli import EXIT_FAIL, EXIT_OK, EXIT_PROBLEMS, run
from tsm_manager.db.repository import ProvisioningOp
from tsm_manager.identity import accounts
from tsm_manager.layout import ProjectLayout
from tsm_manager.provisioning.provisioner import LocalProvisioner, ProvisionError
from tsm_manager.provisioning.reconcile import (
    ACTIVE,
    CHECKED,
    CREATED,
    DISABLED,
    PURGED,
    REFUSED,
    SKIPPED,
    DeviceResult,
    reconcile_accounts,
    target_of,
)
from tsm_manager.provisioning.service import ProvisioningService


@pytest.fixture
def prov(ctx, tmp_path) -> Flaky:
    ProjectLayout(tmp_path, "demo").workspaces.mkdir(parents=True)
    return Flaky(LocalProvisioner(tmp_path), ctx)


@pytest.fixture
def svc(ctx, prov) -> ProvisioningService:
    return ProvisioningService(ctx, prov)


def recreate(tmp_path) -> None:
    shutil.rmtree(tmp_path / "manager" / "local-accounts", ignore_errors=True)


def outcomes(report) -> dict[str, tuple[str, str | None]]:
    return {r.device_id: (r.outcome, r.target) for r in report.results}


def scenario(svc, ctx):
    """Ana ativa, Bia revogada, Caio de usuário bloqueado, Duda expurgada."""
    ana, _ = approved(svc, ctx, "ana", 81)
    bia, _ = approved(svc, ctx, "bia", 82)
    caio, _ = approved(svc, ctx, "caio", 83)
    duda, _ = approved(svc, ctx, "duda", 84)
    svc.revoke(ADMIN, bia)
    svc.block(ADMIN, "caio")
    svc.revoke(ADMIN, duda)
    svc.purge(OPERATOR, duda)
    svc.provisioner.calls.clear()
    return ana, bia, caio, duda


# ------------------------------------------------------------------ alvos


def _op(action, status):
    return ProvisioningOp(1, "d", action, status, None, "t", None)


@pytest.mark.parametrize(("status", "user", "ops", "target"), [
    ("active", "active", [_op("create", "done")], ACTIVE),
    ("active", "active", [], ACTIVE),          # só a aprovação concluída leva a active
    ("active", "blocked", [_op("create", "done"), _op("disable", "pending")], DISABLED),
    ("active", "active", [_op("create", "done"), _op("enable", "pending")], ACTIVE),
    ("revoked", "active", [_op("create", "done"), _op("disable", "done")], DISABLED),
    ("revoked", "active", [_op("create", "done"), _op("delete", "done")], PURGED),
    ("revoked", "active", [_op("create", "done"), _op("delete", "pending")], "purging"),
    ("provisioning", "active", [_op("create", "pending")], "approving"),
    ("pending", "active", [_op("create", "failed")], "never_created"),
    ("expired", "active", [_op("create", "failed"), _op("disable", "done")], "never_created"),
])
def test_target_of_each_state(ctx, status, user, ops, target):
    seed_user(ctx, "u1", status=user, device_status=status)
    with ctx.repo.read() as tx:
        d = tx.get_device("dev-u1")
        u = tx.get_user("u1")
    assert target_of(d, u, ops) == target


# ------------------------------------------------------------------ recriação


def test_recreated_accounts_come_back_with_the_same_uids(svc, ctx, prov, tmp_path, database):
    ana, bia, caio, duda = scenario(svc, ctx)
    uids = {did: device(ctx, did).ssh_uid for did in (ana, bia, caio, duda)}
    assert sorted(uids.values()) == [20000, 20001, 20002, 20003]
    recreate(tmp_path)
    report = reconcile_accounts(svc)
    assert outcomes(report) == {
        "dev-adm": (CREATED, ACTIVE),
        ana: (CREATED, ACTIVE), bia: (CREATED, DISABLED), caio: (CREATED, DISABLED),
        duda: (CHECKED, PURGED)}
    assert report.refused == [] and report.assigned == []
    a = state(prov, device(ctx, ana).ssh_account)
    assert (a.uid, a.expired, a.key_fingerprint) == (uids[ana], False,
                                                     device(ctx, ana).fingerprint)
    for did in (bia, caio):
        s = state(prov, device(ctx, did).ssh_account)
        assert (s.uid, s.expired, s.key_fingerprint) == (uids[did], True, None)
    assert state(prov, device(ctx, duda).ssh_account).exists is False
    verbs = [(v, a) for v, a, _ in prov.calls if v != "inspect_device"]
    assert ("create_device", device(ctx, ana).ssh_account) in verbs
    assert ("create_disabled_device", device(ctx, bia).ssh_account) in verbs
    assert all(a != device(ctx, duda).ssh_account for _, a in verbs)
    event = [e for e in audit_events(database) if e["event"] == "accounts_reconciled"][-1]
    assert (event["refused"], event["uids_assigned"]) == (0, 0)
    assert (event["created"], event["checked"], event["skipped"]) == (4, 1, 0)


def test_reconcile_is_idempotent(svc, ctx, prov, tmp_path):
    scenario(svc, ctx)
    recreate(tmp_path)
    reconcile_accounts(svc)
    before = sorted(p.read_bytes() for p in (tmp_path / "manager" / "local-accounts").iterdir())
    again = reconcile_accounts(svc)
    assert {o for o, _ in outcomes(again).values()} == {CHECKED}
    after = sorted(p.read_bytes() for p in (tmp_path / "manager" / "local-accounts").iterdir())
    assert before == after
    lines = again.lines()
    assert lines[-1] == "reconcile: ok (5 conferido(s), 0 ignorado(s))"


def test_in_progress_and_unfinished_approvals_are_skipped(svc, ctx, prov):
    approving, fp = pending(ctx, "eva", 85)
    accounts.begin_approval(ctx, ADMIN, approving, fingerprint=fp)
    failed, fp = pending(ctx, "fabio", 86)
    prov.failing("create_device")
    with pytest.raises(Exception):
        svc.approve(ADMIN, failed, fp)
    prov.calls.clear()
    report = reconcile_accounts(svc)
    assert outcomes(report)[approving] == (SKIPPED, None)
    assert outcomes(report)[failed] == (SKIPPED, None)
    assert "aprovação em andamento" in next(r for r in report.results
                                            if r.device_id == approving).line()
    assert all(a not in (device(ctx, approving).ssh_account, device(ctx, failed).ssh_account)
               for _, a, _ in prov.calls)


def test_pending_purge_is_skipped(svc, ctx, prov):
    did, _ = approved(svc, ctx)
    svc.revoke(ADMIN, did)
    prov.failing("delete_device")
    svc.purge(OPERATOR, did)
    assert outcomes(reconcile_accounts(svc))[did] == (SKIPPED, None)


def test_pending_enable_does_not_block_and_recover_completes(svc, ctx, prov, tmp_path):
    did, _ = approved(svc, ctx, "ana", 81)
    svc.block(ADMIN, "ana")
    prov.failing("enable_device")
    svc.unblock(ADMIN, "ana")  # enable pendente
    recreate(tmp_path)
    assert outcomes(reconcile_accounts(svc))[did] == (CREATED, ACTIVE)
    assert [r.status for r in svc.recover()] == ["done"]


# ------------------------------------------------------------------ UIDs antigos


def test_devices_without_uid_get_one_in_creation_order(svc, ctx, prov, database, tmp_path,
                                                       clock):
    # admin criado antes; o id dele ("dev-adm") viria depois dos outros na ordem por id
    seed_user(ctx, "adm", role="admin", key=1000, ssh_uid=29999)
    clock.advance(1)
    ana, _ = approved(svc, ctx, "ana", 81)
    clock.advance(1)
    bia, _ = approved(svc, ctx, "bia", 82)
    clock.advance(1)
    duda, _ = approved(svc, ctx, "duda", 84)
    svc.revoke(ADMIN, duda)
    svc.purge(OPERATOR, duda)
    with ctx.repo.write() as tx:  # como antes da migration do UID
        tx.conn.execute("UPDATE devices SET ssh_uid = NULL")
    recreate(tmp_path)
    report = reconcile_accounts(svc)
    # ordem de criação: adm (semeado antes), ana, bia; o expurgado não recebe UID
    assert [(did, uid) for did, _, uid in report.assigned] == [
        ("dev-adm", 20000), (ana, 20001), (bia, 20002)]
    assert device(ctx, duda).ssh_uid is None
    assert outcomes(report)[duda] == (CHECKED, PURGED)
    assert report.lines()[0] == (f"reconcile: UID 20000 atribuído ao dispositivo dev-adm "
                                 f"({device(ctx, 'dev-adm').ssh_account})")
    events = [e for e in audit_events(database) if e["event"] == "device_uid_assigned"]
    assert [(e["device"], e["uid"]) for e in events] == [
        ("dev-adm", 20000), (ana, 20001), (bia, 20002)]
    assert state(prov, device(ctx, ana).ssh_account).uid == 20001


def test_exhausted_range_refuses_the_devices_left_without_uid(svc, ctx, prov, tmp_path):
    ana, _ = approved(svc, ctx, "ana", 81)
    bia, _ = approved(svc, ctx, "bia", 82)
    with ctx.repo.write() as tx:
        tx.conn.execute("UPDATE devices SET ssh_uid = NULL WHERE id != 'dev-adm'")
    with ctx.repo.write() as tx:
        tx.conn.execute("UPDATE devices SET ssh_uid = 20000 WHERE id = 'dev-adm'")
    ctx.uid_range = (20000, 20000)  # o único UID da faixa já é do admin
    recreate(tmp_path)
    report = reconcile_accounts(svc)
    assert report.assigned == []
    refused = {r.device_id: r.detail for r in report.refused}
    assert refused[ana].startswith("sem UID: faixa de UID esgotada")
    assert refused[bia] == "sem UID: faixa esgotada"
    assert report.lines()[-1] == "reconcile: 2 dispositivo(s) recusado(s); nada divergente " \
                                 "foi corrigido"


# ------------------------------------------------------------------ divergências


def test_uid_outside_the_configured_range_is_refused(svc, ctx, prov):
    ana, _ = approved(svc, ctx, "ana", 81)
    ctx.uid_range = (25000, 25999)
    prov.calls.clear()
    report = reconcile_accounts(svc)
    detail = {r.device_id: r.detail for r in report.refused}[ana]
    assert detail == "UID 20000 fora da faixa 25000-25999 de provisioner.uid_range"
    assert all(a != device(ctx, ana).ssh_account for _, a, _ in prov.calls)


def test_conflict_is_refused_and_the_other_devices_are_still_reconciled(svc, ctx, prov,
                                                                         tmp_path):
    ana, bia, _, _ = scenario(svc, ctx)
    recreate(tmp_path)
    states = tmp_path / "manager" / "local-accounts"
    states.mkdir(parents=True)
    # outra conta ocupa o UID da Ana (passwd restaurado de outro lugar, por exemplo)
    (states / "tsm-d-ffffffffffff.json").write_text(json.dumps(
        {"project": "demo", "uid": device(ctx, ana).ssh_uid, "key": None, "expired": True}),
        encoding="utf-8")
    report = reconcile_accounts(svc)
    refused = {r.device_id: r.detail for r in report.refused}
    assert list(refused) == [ana]
    assert "pertence a outra conta (tsm-d-ffffffffffff)" in refused[ana]
    assert outcomes(report)[bia] == (CREATED, DISABLED)
    assert state(prov, device(ctx, ana).ssh_account).exists is False


def test_failed_check_after_creation_is_refused(svc, ctx, prov, tmp_path):
    ana, _ = approved(svc, ctx, "ana", 81)
    recreate(tmp_path)
    import dataclasses
    prov.tamper = lambda i: dataclasses.replace(i, uid=1)
    report = reconcile_accounts(svc)
    assert {r.device_id: r.detail for r in report.refused}[ana].startswith(
        "UID da conta difere do banco")


def test_provisioner_failure_is_refused(svc, ctx, prov):
    ana, _ = approved(svc, ctx, "ana", 81)
    prov.fail["create_device"] = [ProvisionError("conflict", "create-device: conta x")]
    report = reconcile_accounts(svc)
    assert {r.device_id: r.detail for r in report.refused}[ana] == \
        "conflict: create-device: conta x"


def test_result_line_without_uid():
    result = DeviceResult("d1", "tsm-d-x", None, REFUSED, ACTIVE, "sem UID")
    assert result.line() == "reconcile: dispositivo d1 (tsm-d-x, UID -): recusado: sem UID"


# ------------------------------------------------------------------ linha de comando


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "manager.json"
    p.write_text(json.dumps({
        "version": 2, "root": "srv", "shared_group": "tsm-readers",
        "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
        "projects": [{"id": "demo"}],
    }), encoding="utf-8")
    return p


def tsm_manager(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = run(list(args), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_cli_reconcile(cfg, tmp_path):
    code, _, err = tsm_manager("reconcile", "--config", str(cfg))
    assert code == EXIT_FAIL and "tsm-manager migrate" in err
    assert tsm_manager("migrate", "--config", str(cfg))[0] == EXIT_OK
    code, out, _ = tsm_manager("reconcile", "--config", str(cfg))
    assert (code, out) == (EXIT_OK, "reconcile: ok (0 conferido(s), 0 ignorado(s))\n")


def test_cli_reconcile_with_a_refused_device(cfg, tmp_path, monkeypatch):
    assert tsm_manager("migrate", "--config", str(cfg))[0] == EXIT_OK
    from tsm_manager.provisioning import reconcile as module

    def refused(service):
        report = module.ReconcileReport()
        report.results.append(DeviceResult("d1", "tsm-d-x", 20000, REFUSED, ACTIVE, "x"))
        return report

    monkeypatch.setattr(module, "reconcile_accounts", refused)
    code, out, _ = tsm_manager("reconcile", "--config", str(cfg))
    assert code == EXIT_PROBLEMS
    assert out.splitlines()[0] == "reconcile: dispositivo d1 (tsm-d-x, UID 20000): recusado: x"
