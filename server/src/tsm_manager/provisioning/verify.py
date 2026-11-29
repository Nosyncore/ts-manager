"""Conferência banco × contas × vínculos (``tsm-manager verify``).

Para cada dispositivo com conta atribuída, o ``inspect-device`` do provisionador é comparado
com o estado que o banco exige (o mesmo alvo da reconciliação), usando as mesmas
conferências do ``ProvisioningService``:

- ativo, revogado e de usuário bloqueado têm UID no banco, dentro da faixa da config
  (``sem UID`` → rode ``reconcile``);
- dispositivo ``active`` de usuário ``active``: conta criada e conferida (grupos, chave,
  UID e GID da conta iguais ao do banco, home, portão e ``tree/`` com o dono e o modo
  certos, agente Mutagen no home);
- revogado ou de usuário bloqueado: conta presente (a reconciliação a recria), expirada,
  sem chave e sem processos, com o mesmo UID, donos e agente;
- expurgado (``delete`` concluída): conta, chave e workspace removidos;
- aprovação que falhou (``pending``/``expired`` com conta): sem chave, expirada ou ausente;
- dispositivo com operação pendente: só a pendência é informada (rode ``recover``).

Vínculos: o dispositivo existe, o ``workspace`` é a conta dele, e todo dispositivo ``active``
tem vínculo no projeto do convite. Contas no sistema sem dispositivo no banco não são
procuradas: o helper não tem verbo de listagem.
"""

from __future__ import annotations

from tsm_manager.provisioning.provisioner import ProvisionError
from tsm_manager.provisioning.reconcile import ACTIVE, DISABLED, PURGED, target_of
from tsm_manager.provisioning.service import ProvisioningService


def verify_accounts(service: ProvisioningService) -> list[str]:
    ctx = service.ctx
    with ctx.repo.read() as tx:
        devices = tx.list_devices()
        users = {u.id: u for u in tx.list_users()}
        projects = {d.id: (tx.get_invite(d.invite_id).project_id
                           if tx.get_invite(d.invite_id) else None) for d in devices}
        ops = {d.id: tx.ops_for_device(d.id) for d in devices}
        bindings = tx.list_bindings()
    problems: list[str] = []
    by_id = {d.id: d for d in devices}
    for d in devices:
        project = projects[d.id]
        if d.ssh_account is None or project is None:
            continue
        label = f"dispositivo {d.id} ({d.ssh_account})"
        pending = sorted({op.action for op in ops[d.id] if op.status == "pending"})
        if pending:
            problems.append(f"{label}: operação pendente ({', '.join(pending)}); "
                            "rode recover")
            continue
        problem = _account_problem(service, d, project,
                                   target_of(d, users[d.user_id], ops[d.id]))
        if problem:
            problems.append(f"{label}: {problem}")
    bound = set()
    for b in bindings:
        device = by_id.get(b.device_id)
        bound.add((b.project_id, b.device_id))
        if device is None:
            problems.append(f"vínculo {b.id}: dispositivo inexistente")
        elif device.ssh_account != b.workspace:
            problems.append(f"vínculo {b.id}: workspace {b.workspace} difere da conta "
                            f"{device.ssh_account}")
    for d in devices:
        if d.status == "active" and (projects[d.id], d.id) not in bound:
            problems.append(f"dispositivo {d.id}: ativo sem vínculo em {projects[d.id]}")
    return problems


def _account_problem(service: ProvisioningService, device, project: str,
                     target: str) -> str | None:
    lo, hi = service.ctx.uid_range
    if target in (ACTIVE, DISABLED):  # contas que precisam existir
        if device.ssh_uid is None:
            return "sem UID; rode reconcile"
        if not lo <= device.ssh_uid <= hi:
            return f"UID {device.ssh_uid} fora da faixa {lo}-{hi} de provisioner.uid_range"
    try:
        insp = service.provisioner.inspect_device(device.ssh_account, project)
    except ProvisionError as exc:
        return f"inspect falhou: {exc}"
    if target == PURGED:
        return service.deleted_problem(insp)
    if target == ACTIVE:
        return service.created_problem(insp, device)
    if target == DISABLED:
        if not insp.exists:
            return "conta ausente; rode reconcile"
        return service.restored_disabled_problem(insp, device)
    return service.disabled_problem(insp)
