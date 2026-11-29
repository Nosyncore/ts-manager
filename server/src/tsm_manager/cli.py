"""CLI ``tsm-manager`` (no servidor).

Comandos: ``migrate``, ``init-project``, ``serve``, ``recover``, ``reconcile``, ``verify``,
``tls`` (``init``, ``renew``, ``status``: CA privada e certificado do servidor), ``backup``
e ``restore`` (estado do Manager num arquivo ``tar`` com manifesto; ver ``backup``) e os de
identidade (``bootstrap-admin``, ``invites``, ``requests``, ``users``, ``devices``; ver
``cli_identity``).

``serve`` escuta no endereço de ``api`` na config (``--host``/``--port`` têm precedência);
fora do loopback, só com TLS.

``serve``, ``init-project``, ``recover``, ``reconcile``, ``verify`` e os de identidade recusam
banco ausente ou desatualizado: o banco é criado e atualizado só pelo ``migrate``.

Códigos de saída: 0 sucesso; 1 falha ou recusa; 2 config/uso inválido; 3 concluído com
pendências (``verify`` com problemas, ``reconcile`` com dispositivo recusado, operação de
provisionamento pendente, ``migrate --status`` com banco ausente ou migrations pendentes,
``tls`` com arquivo existente ou problema no certificado). ``backup`` e ``restore``: 1 falha
de E/S, 2 uso (fora de root em POSIX), 3 recusa (projeto ocupado, espaço insuficiente,
arquivo que não confere, destino não vazio).

``restore`` não lê a config de ``--config``: ela é o destino da config guardada no arquivo.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from tsm_manager import __version__, cli_identity
from tsm_manager.config import (  # noqa: F401 - is_loopback reexportado
    ManagerConfig,
    ManagerConfigError,
    is_loopback,
    load_manager_config,
)
from tsm_manager.db import Database, MigrationError, require_current, schema_status, server_id
from tsm_manager.db import upgrade as db_upgrade
from tsm_manager.identity.base import IdentityError
from tsm_manager.project import ProjectError
from tsm_manager.startup import StartupError

EXIT_OK, EXIT_FAIL, EXIT_CONFIG, EXIT_PROBLEMS = 0, 1, 2, 3


def _with_config(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", "-c", required=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tsm-manager", description="TS Manager — servidor")
    p.add_argument("--version", action="version", version=f"tsm-manager {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="comando")
    mg = sub.add_parser("migrate", help="cria ou atualiza o banco do Manager")
    _with_config(mg)
    mg.add_argument("--status", action="store_true", help="só mostra a versão do esquema")
    ip = sub.add_parser("init-project", help="cria o Git interno, r1 e o shared")
    _with_config(ip)
    ip.add_argument("--project", required=True)
    ip.add_argument("--from", dest="source", required=True, help="diretório da revisão r1")
    sv = sub.add_parser("serve", help="sobe a API (fora do loopback, só com TLS)")
    _with_config(sv)
    sv.add_argument("--host", default=None, help="padrão: api.host (127.0.0.1)")
    sv.add_argument("--port", type=int, default=None, help="padrão: api.port (8740)")
    rc = sub.add_parser("recover", help="conclui operações do diário e de provisionamento")
    _with_config(rc)
    rn = sub.add_parser("reconcile", help="recria ou confere as contas SSH a partir do banco")
    _with_config(rn)
    vf = sub.add_parser("verify", help="confere shared, revision.json, vínculos, diário e "
                                       "contas")
    _with_config(vf)
    tl = sub.add_parser("tls", help="CA privada e certificado do servidor")
    tsub = tl.add_subparsers(dest="tls_command", required=True, metavar="ação")
    for name, text in (("init", "gera a CA e o certificado do servidor"),
                       ("renew", "certificado novo do servidor com a mesma CA"),
                       ("status", "mostra e confere CA e certificado")):
        tp = tsub.add_parser(name, help=text)
        _with_config(tp)
        if name != "status":
            tp.add_argument("--ip", action="append", default=[], help="IP no SAN (repetível)")
            tp.add_argument("--dns", action="append", default=[],
                            help="nome no SAN (repetível)")
    bk = sub.add_parser("backup", help="estado do Manager num arquivo em <root>/backups (root)")
    _with_config(bk)
    bk.add_argument("--with-workspaces", action="store_true",
                    help="inclui os workspaces dos dispositivos (o Mutagen os repõe)")
    bk.add_argument("--keep", type=int, default=None,
                    help="depois do backup, mantém só os N mais recentes")
    rs = sub.add_parser("restore", help="restaura um backup num <root> vazio (root)")
    rs.add_argument("archive", help="arquivo tsm-backup-*.tar (com o .sha256 ao lado)")
    rs.add_argument("--config", "-c", required=True,
                    help="onde gravar a config do backup (não pode existir)")
    rs.add_argument("--check", action="store_true", help="só confere, sem gravar")
    cli_identity.add_commands(sub, _with_config)
    return p


def run(argv: Sequence[str], out: TextIO | None = None, err: TextIO | None = None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    args = build_parser().parse_args(list(argv))
    if args.command == "restore":
        return _restore(args, out, err)
    try:
        cfg = load_manager_config(args.config)
    except ManagerConfigError as exc:
        err.write(f"tsm-manager: config inválida: {exc}\n")
        return EXIT_CONFIG
    if args.command == "migrate":
        return _migrate(cfg, args.status, out, err)
    if args.command == "tls":
        return _tls(cfg, args, out, err)
    if args.command == "backup":
        return _backup(cfg, args, out, err)
    listen = None
    if args.command == "serve":
        from tsm_manager.serving import ListenError, load_tls, resolve_listen
        from tsm_manager.startup import check_process_groups

        try:
            listen = resolve_listen(cfg.api, args.host, args.port)
        except ListenError as exc:
            err.write(f"tsm-manager: {exc}\n")
            return EXIT_CONFIG
        try:
            load_tls(listen)
            check_process_groups(cfg)
        except (ListenError, StartupError) as exc:
            err.write(f"tsm-manager: {exc}\n")
            return EXIT_FAIL

    from tsm_manager.services import Manager

    db = Database(cfg.database)
    try:
        require_current(db)
    except MigrationError as exc:
        db.close()
        err.write(f"tsm-manager: {exc}\n")
        return EXIT_FAIL
    manager = Manager(cfg, db=db)
    try:
        match args.command:
            case "init-project":
                return _init_project(manager, args, out, err)
            case "recover":
                return _recover(manager, out)
            case "reconcile":
                return _reconcile(manager, out)
            case "verify":
                return _verify(manager, out)
            case "serve":
                return _serve(manager, listen, out)
            case _:
                return cli_identity.run(args, manager, out)
    except ProjectError as exc:
        err.write(f"tsm-manager: {exc}\n")
        return EXIT_FAIL
    except StartupError as exc:
        err.write(f"tsm-manager: {exc}\n")
        return EXIT_FAIL
    except IdentityError as exc:
        err.write(f"tsm-manager: {exc.code}: {exc.message}\n")
        return EXIT_FAIL
    finally:
        manager.close()


def _init_project(manager, args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    svc = manager.projects.get(args.project)
    if svc is None:
        err.write(f"tsm-manager: projeto desconhecido: {args.project}\n")
        return EXIT_CONFIG
    outcome = svc.init_project(Path(args.source))
    if outcome.status != "published":
        for e in outcome.payload.get("errors", []):
            err.write(f"  {e['path']}: {e['reason']}\n")
        return EXIT_FAIL
    out.write(f"{args.project}: r1 {outcome.payload['commit'][:12]}\n")
    return EXIT_OK


def _recover(manager, out: TextIO) -> int:
    for note in manager.recover_all():
        out.write(note + "\n")
    code = EXIT_OK
    for r in manager.identity.provisioning.recover():
        line = f"provisionamento: operação {r.op_id} ({r.action}, dispositivo " \
               f"{r.device_id}): {r.status}"
        out.write(line + (f" — {r.error}" if r.error else "") + "\n")
        if r.status == "pending":
            code = EXIT_PROBLEMS
    out.write("recover: ok\n" if code == EXIT_OK else "recover: operações ainda pendentes\n")
    return code


def _reconcile(manager, out: TextIO) -> int:
    from tsm_manager.provisioning.reconcile import reconcile_accounts

    report = reconcile_accounts(manager.identity.provisioning)
    for line in report.lines():
        out.write(line + "\n")
    return EXIT_PROBLEMS if report.refused else EXIT_OK


def _verify(manager, out: TextIO) -> int:
    problems = []
    for pid, svc in manager.projects.items():
        if not svc.initialized:
            problems.append(f"{pid}: não inicializado")
            continue
        problems += [f"{pid}: {p}" for p in svc.verify()]
    from tsm_manager.provisioning.verify import verify_accounts

    problems += verify_accounts(manager.identity.provisioning)
    for p in problems:
        out.write(p + "\n")
    out.write("verify: ok\n" if not problems else "")
    return EXIT_PROBLEMS if problems else EXIT_OK


def _tls(cfg: ManagerConfig, args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from tsm_manager import tls

    try:
        if args.tls_command == "status":
            st = tls.status(cfg)
            for line in st.lines:
                out.write(line + "\n")
            for line in st.warnings:
                out.write(f"aviso: {line}\n")
            for line in st.problems:
                out.write(f"problema: {line}\n")
            out.write("tls: ok\n" if not st.problems else "")
            return EXIT_PROBLEMS if st.problems else EXIT_OK
        san = tls.San.parse(args.ip, args.dns) if args.ip or args.dns else None
        if args.tls_command == "init":
            if san is None:
                raise tls.TlsError(tls.EXIT_USAGE, "informe ao menos um --ip ou --dns")
            issued = tls.init(cfg, san)
            out.write(f"CA criada em {cfg.api.tls_dir} (chave em ca/; guarde uma cópia fora "
                      "do servidor)\n")
        else:
            issued = tls.renew(cfg, san)
            out.write("certificado do servidor renovado; reinicie o serviço para carregá-lo\n")
    except tls.TlsError as exc:
        err.write(f"tsm-manager: {exc}\n")
        return exc.code
    except OSError as exc:
        err.write(f"tsm-manager: tls: {exc}\n")
        return EXIT_FAIL
    out.write(f"servidor: {issued.san.describe()}, válido até {issued.not_after}\n")
    out.write(f"CA fingerprint: {issued.ca_fingerprint}\n")
    return EXIT_OK


def _backup(cfg: ManagerConfig, args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from tsm_manager import backup

    try:
        rep = backup.backup(cfg, with_workspaces=args.with_workspaces, keep=args.keep)
    except backup.BackupError as exc:
        err.write(f"tsm-manager: backup: {exc}\n")
        return exc.code
    except OSError as exc:
        err.write(f"tsm-manager: backup falhou: {exc}\n")
        return EXIT_FAIL
    out.write(f"backup: {rep.path}\n"
              f"tamanho: {rep.size} bytes; entradas: {rep.entries}; workspaces: "
              f"{'sim' if rep.with_workspaces else 'não'}\n"
              f"sha256: {rep.sha256}\n"
              f"tempo com os projetos travados: {rep.lock_s:.1f} s; total: {rep.total_s:.1f} s\n")
    for name in rep.removed:
        out.write(f"removido (retenção): {name}\n")
    return EXIT_OK


def _restore(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from tsm_manager import backup

    try:
        rep = backup.restore(args.archive, args.config, check_only=args.check)
    except backup.BackupError as exc:
        err.write(f"tsm-manager: restore: {exc}\n")
        return exc.code
    except OSError as exc:
        err.write(f"tsm-manager: restore falhou: {exc}\n")
        return EXIT_FAIL
    m = rep.manifest
    out.write(f"arquivo conferido: {Path(args.archive).name} (criado em {m.created_at}, "
              f"server_id {m.server_id}, esquema {m.schema}, {len(m.entries)} entradas, "
              f"workspaces: {'sim' if m.with_workspaces else 'não'})\n")
    if not rep.restored:
        out.write(f"destino: {rep.root} (vazio) e {rep.config}; nada gravado (--check)\n")
        return EXIT_OK
    pending = rep.latest_schema - m.schema
    out.write(f"restaurado em {rep.root}; config em {rep.config}\n"
              f"esquema: versão {m.schema} de {rep.latest_schema}"
              + (f" ({pending} migration(s) pendente(s): o migrate da subida aplica)"
                 if pending else "") + "\n"
              "próximos passos:\n"
              "  - subir o serviço: o entrypoint roda migrate e reconcile (contas SSH a partir "
              "do banco)\n"
              "  - antes de um 'tls renew', trazer tls/ca/ca.key da cópia do operador\n"
              "  - com outro IP: 'tsm-manager tls renew --ip <IP>', ssh.host na config e a URL "
              "nos Clients\n")
    return EXIT_OK


def _serve(manager, listen, out: TextIO) -> int:
    from tsm_manager.api import create_app
    from tsm_manager.logs import LogWriter
    from tsm_manager.serving import build_server
    from tsm_manager.startup import prepare_identity

    log = LogWriter(out)  # linhas inteiras, uma trava para todas as threads
    manager.db.audit_sink = log.event  # eventos de auditoria, depois de cada commit
    maintenance = prepare_identity(manager, log=log)
    server = build_server(create_app(manager, request_log=log), listen)
    log(f"API em {listen.url}" + (" (TLS)" if listen.tls else ""))
    maintenance.start()
    out.flush()
    try:
        server.run()
    finally:
        maintenance.stop()
    return EXIT_OK


def _migrate(cfg: ManagerConfig, status_only: bool, out: TextIO, err: TextIO) -> int:
    if status_only and not cfg.database.is_file():
        out.write(f"banco: ausente ({cfg.database})\n")
        return EXIT_PROBLEMS
    db = Database(cfg.database)
    try:
        if status_only:
            st = schema_status(db)
            out.write(f"banco: {cfg.database}\nesquema: versão {st.current} de {st.latest}\n")
            for mg in st.pending:
                out.write(f"  pendente: {mg.version:04d}_{mg.name}\n")
            return EXIT_OK if st.up_to_date else EXIT_PROBLEMS
        applied = db_upgrade(db, backup_dir=cfg.backups)
        st = schema_status(db)
        for v in applied:
            out.write(f"aplicada: {v:04d}\n")
        out.write(f"esquema: versão {st.current} de {st.latest}; server_id {server_id(db)}\n")
        return EXIT_OK
    except MigrationError as exc:
        err.write(f"tsm-manager: {exc}\n")
        return EXIT_FAIL
    finally:
        db.close()


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    return run(sys.argv[1:] if argv is None else argv)
