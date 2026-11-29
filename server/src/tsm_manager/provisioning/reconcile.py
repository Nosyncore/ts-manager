"""Reconciliação das contas SSH a partir do banco (``tsm-manager reconcile``).

O banco é a fonte das contas: recriar o contêiner, atualizar a imagem ou restaurar um backup
perde ``/etc/passwd``, os homes e as chaves autorizadas, e a reconciliação os reconstrói com
o mesmo UID de antes. Roda na subida do contêiner (entrypoint), antes de o sshd aceitar
logins, e pode ser repetida a qualquer momento: é idempotente.

1. Dispositivos com conta e sem UID (anteriores ao UID fixo) recebem um, em ordem de
   criação, com o evento ``device_uid_assigned``; os já expurgados, não.
2. Cada dispositivo com conta, em ordem de criação, vai ao estado que o banco determina:

   - **ativo** (dispositivo e usuário ``active``): ``create-device`` com o UID e a chave do
     banco, conferido como na aprovação;
   - **desativado** (revogado, ou ativo de usuário bloqueado):
     ``create-disabled-device`` (conta expirada, sem chave, sem processos), conferido;
   - **expurgado** (``delete`` concluída): só a conferência de que conta, chave e workspace
     não existem;
   - aprovação em andamento, expurgo pendente ou aprovação que nunca concluiu: ignorado (o
     ``recover`` do ``serve`` conclui a operação pendente; sem aprovação concluída, não há
     conta a reconstruir).

   Operações ``disable``/``enable`` pendentes não impedem a reconciliação: o alvo vem do
   estado do dispositivo e do usuário, e o ``recover`` repete a operação sobre a conta já
   reconciliada.

Nada divergente é corrigido: conta com outro UID, UID de outra conta, dono diferente no
workspace ou UID fora da faixa da config viram recusa, com o esperado e o encontrado. Todos
os dispositivos são tentados; o evento ``accounts_reconciled`` registra as contagens.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tsm_manager.db.repository import Device, ProvisioningOp, User
from tsm_manager.identity import accounts
from tsm_manager.identity.base import IdentityError
from tsm_manager.provisioning.provisioner import ProvisionError
from tsm_manager.provisioning.service import ProvisioningService

ACTIVE, DISABLED, PURGED = "active", "disabled", "purged"
CREATED, CHECKED, SKIPPED, REFUSED = "created", "checked", "skipped", "refused"
_SKIP_REASONS = {
    "approving": "aprovação em andamento (o recover conclui)",
    "purging": "expurgo pendente (o recover conclui)",
    "never_created": "aprovação não concluída; nenhuma conta a reconstruir",
}
_DONE_TEXT = {
    (ACTIVE, CREATED): "conta criada", (ACTIVE, CHECKED): "conta conferida",
    (DISABLED, CREATED): "conta desativada criada",
    (DISABLED, CHECKED): "conta desativada conferida",
    (PURGED, CHECKED): "expurgo conferido",
}


@dataclass(frozen=True)
class DeviceResult:
    device_id: str
    account: str
    uid: int | None
    outcome: str                    # created | checked | skipped | refused
    target: str | None = None       # active | disabled | purged (None quando ignorado)
    detail: str | None = None

    def line(self) -> str:
        head = f"reconcile: dispositivo {self.device_id} ({self.account}, UID " \
               f"{self.uid if self.uid is not None else '-'}): "
        if self.outcome == SKIPPED:
            return head + f"ignorado: {self.detail}"
        if self.outcome == REFUSED:
            return head + f"recusado: {self.detail}"
        return head + _DONE_TEXT[(self.target, self.outcome)]


@dataclass
class ReconcileReport:
    assigned: list[tuple[str, str, int]] = field(default_factory=list)
    results: list[DeviceResult] = field(default_factory=list)

    @property
    def refused(self) -> list[DeviceResult]:
        return [r for r in self.results if r.outcome == REFUSED]

    def count(self, outcome: str) -> int:
        return sum(1 for r in self.results if r.outcome == outcome)

    def lines(self) -> list[str]:
        out = [f"reconcile: UID {uid} atribuído ao dispositivo {did} ({account})"
               for did, account, uid in self.assigned]
        out += [r.line() for r in self.results]
        accounts_done = self.count(CREATED) + self.count(CHECKED)
        if self.refused:
            out.append(f"reconcile: {len(self.refused)} dispositivo(s) recusado(s); nada "
                       "divergente foi corrigido")
        else:
            out.append(f"reconcile: ok ({accounts_done} conferido(s), "
                       f"{self.count(SKIPPED)} ignorado(s))")
        return out


def target_of(device: Device, user: User, ops: list[ProvisioningOp]) -> str:
    """Estado que o banco determina para a conta do dispositivo (ou o motivo de ignorá-lo).

    Só a aprovação concluída leva a ``active``, e só ``active`` leva a ``revoked``: os dois
    estados implicam uma conta criada. ``pending``/``expired`` com conta vêm de uma aprovação
    que falhou.
    """
    done = {op.action for op in ops if op.status == "done"}
    pending = {op.action for op in ops if op.status == "pending"}
    if "delete" in done:
        return PURGED
    if "delete" in pending:
        return "purging"
    if device.status == "provisioning":
        return "approving"
    if device.status == "active" and user.status == "active":
        return ACTIVE
    if device.status in ("active", "revoked"):
        return DISABLED
    return "never_created"


def assign_missing_uids(service: ProvisioningService) -> tuple[list[tuple[str, str, int]],
                                                                dict[str, str]]:
    """UIDs dos dispositivos com conta e sem UID, em ordem de criação, numa transação.

    Devolve os atribuídos e, para os que não couberam na faixa, o motivo.
    """
    ctx = service.ctx
    assigned: list[tuple[str, str, int]] = []
    failed: dict[str, str] = {}
    with ctx.repo.write() as tx:
        for d in tx.list_devices():
            if d.ssh_account is None or d.ssh_uid is not None:
                continue
            if any(op.action == "delete" and op.status == "done"
                   for op in tx.ops_for_device(d.id)):
                continue  # expurgado: não há conta a reconstruir
            if failed:
                failed[d.id] = "sem UID: faixa esgotada"
                continue
            try:
                uid = accounts.allocate_uid(tx, ctx.uid_range)
            except IdentityError as exc:
                failed[d.id] = f"sem UID: {exc.message}"
                continue
            tx.update_device(d.id, ssh_uid=uid)
            ctx.audit(tx, "device_uid_assigned", device=d.id, account=d.ssh_account, uid=uid)
            assigned.append((d.id, d.ssh_account, uid))
    return assigned, failed


def reconcile_accounts(service: ProvisioningService) -> ReconcileReport:
    ctx, provisioner = service.ctx, service.provisioner
    report = ReconcileReport()
    report.assigned, no_uid = assign_missing_uids(service)
    with ctx.repo.read() as tx:
        devices = [d for d in tx.list_devices() if d.ssh_account is not None]
        users = {u.id: u for u in tx.list_users()}
        projects = {d.id: tx.get_invite(d.invite_id).project_id for d in devices}
        ops = {d.id: tx.ops_for_device(d.id) for d in devices}
    lo, hi = ctx.uid_range
    for d in devices:
        target = target_of(d, users[d.user_id], ops[d.id])

        def result(outcome: str, detail: str | None = None, *, device: Device = d,
                   target: str = target) -> DeviceResult:
            known = target if target in (ACTIVE, DISABLED, PURGED) else None
            return DeviceResult(device.id, device.ssh_account, device.ssh_uid, outcome,
                                known, detail)

        if target in _SKIP_REASONS:
            report.results.append(result(SKIPPED, _SKIP_REASONS[target]))
            continue
        if d.ssh_uid is None and target != PURGED:
            report.results.append(result(REFUSED, no_uid.get(d.id, "sem UID")))
            continue
        if d.ssh_uid is not None and not lo <= d.ssh_uid <= hi and target != PURGED:
            report.results.append(result(REFUSED, f"UID {d.ssh_uid} fora da faixa {lo}-{hi} "
                                                  "de provisioner.uid_range"))
            continue
        account, project = d.ssh_account, projects[d.id]
        try:
            created = False
            if target == ACTIVE:
                created = provisioner.create_device(account, project, d.ssh_uid, d.public_key)
                problem = service.created_problem(
                    provisioner.inspect_device(account, project), d)
            elif target == DISABLED:
                created = provisioner.create_disabled_device(account, project, d.ssh_uid)
                problem = service.restored_disabled_problem(
                    provisioner.inspect_device(account, project), d)
            else:
                problem = service.deleted_problem(provisioner.inspect_device(account, project))
        except ProvisionError as exc:
            problem = str(exc)
        if problem is not None:
            report.results.append(result(REFUSED, problem))
        else:
            report.results.append(result(CREATED if created else CHECKED))
    with ctx.repo.write() as tx:
        ctx.audit(tx, "accounts_reconciled", created=report.count(CREATED),
                  checked=report.count(CHECKED), skipped=report.count(SKIPPED),
                  refused=len(report.refused), uids_assigned=len(report.assigned))
    return report
