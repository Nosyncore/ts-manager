"""Instalação do Client pelo pacote (``install.ps1``): ``install.json`` ao lado da venv.

Layout da pasta de instalação (padrão ``%LOCALAPPDATA%\\Programs\\tsm``)::

    venv\\                         venv com tsm-client e tsm-common
    mutagen\\v<versão>\\<plataforma>\\ Mutagen fixado (mesmo layout do ``.tools``)
    bin\\tsm.exe                   launcher do tsm (único item no PATH do usuário)
    uninstall.ps1
    install.json                  gravado por último: marca a instalação completa

O ``tsm`` acha a pasta por ``sys.prefix`` (a venv) e usa o ``install.json`` para o Mutagen,
o OpenSSH e o Git, depois da config do ``<home>`` e antes do ``.tools`` do repositório e
dos caminhos fixos. Sem ``install.json`` (repositório, testes), nada muda.

``python -I -m tsm_client.install record --root <pasta> --python <python.exe>
--python-version <x.y.z> --git-root <raiz do Git> --version <v> --commit <c>`` grava o arquivo
(usado pelo ``install.ps1``, depois de conferir o Git).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tsm_client.adapters.mutagen import pins

INSTALL_FILE = "install.json"
INSTALL_FORMAT = 1
TESTED_PYTHON = (3, 13)
MIN_PYTHON = (3, 13)

_TOP = {"format", "package", "python", "git", "mutagen", "installed_at"}
_FIELDS = {
    "package": {"version", "commit"},
    "python": {"executable", "version"},
    "git": {"root", "git", "ssh_dir"},
    "mutagen": {"version", "executable"},
}


class InstallError(ValueError):
    """``install.json`` ilegível ou inválido, ou instalação incompleta."""


@dataclass(frozen=True)
class Installation:
    root: Path
    version: str
    commit: str
    python: Path
    python_version: str
    git_root: Path
    git: Path
    ssh_dir: Path
    mutagen_version: str
    mutagen: Path
    installed_at: str

    @property
    def path(self) -> Path:
        return self.root / INSTALL_FILE


def install_root(prefix: str | None = None) -> Path:
    """Pasta da instalação: a pasta que contém a venv em execução."""
    return Path(prefix if prefix is not None else sys.prefix).parent


def _obj(value: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InstallError(f"{where}: esperado um objeto JSON")
    missing = sorted(allowed - value.keys())
    unknown = sorted(value.keys() - allowed)
    if missing:
        raise InstallError(f"{where}: campo ausente: {', '.join(missing)}")
    if unknown:
        raise InstallError(f"{where}: campo desconhecido: {', '.join(unknown)}")
    return value


def _text(obj: dict[str, Any], key: str, where: str) -> str:
    value = obj[key]
    if not isinstance(value, str) or not value:
        raise InstallError(f"{where}.{key}: esperado texto não vazio")
    return value


def _abs(obj: dict[str, Any], key: str, where: str) -> Path:
    value = _text(obj, key, where)
    if not os.path.isabs(value):
        raise InstallError(f"{where}.{key}: caminho absoluto esperado")
    return Path(value)


def parse(data: Any, root: Path) -> Installation:
    top = _obj(data, INSTALL_FILE, _TOP)
    if top["format"] != INSTALL_FORMAT or isinstance(top["format"], bool):
        raise InstallError(f"{INSTALL_FILE}: format {top['format']!r} não suportado")
    pkg, py, git, mu = (_obj(top[k], k, _FIELDS[k]) for k in ("package", "python", "git",
                                                                "mutagen"))
    return Installation(
        root=root, version=_text(pkg, "version", "package"),
        commit=_text(pkg, "commit", "package"),
        python=_abs(py, "executable", "python"), python_version=_text(py, "version", "python"),
        git_root=_abs(git, "root", "git"), git=_abs(git, "git", "git"),
        ssh_dir=_abs(git, "ssh_dir", "git"),
        mutagen_version=_text(mu, "version", "mutagen"),
        mutagen=_abs(mu, "executable", "mutagen"),
        installed_at=_text(top, "installed_at", INSTALL_FILE))


def load(root: Path) -> Installation | None:
    """``Installation`` de ``root``, ou ``None`` sem ``install.json``."""
    path = root / INSTALL_FILE
    try:
        raw = path.read_text("utf-8-sig")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise InstallError(f"{path}: ilegível: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise InstallError(f"{path}: JSON inválido: {exc}") from exc
    try:
        return parse(data, root)
    except InstallError as exc:
        raise InstallError(f"{path}: {exc}") from exc


def current(prefix: str | None = None) -> Installation | None:
    """Instalação do ``tsm`` em execução (``None`` fora de uma instalação pelo pacote)."""
    return load(install_root(prefix))


def python_note(version: tuple[int, ...]) -> tuple[str, bool]:
    """Nota e situação da versão do Python: abaixo do mínimo é erro; acima da testada, aviso."""
    if tuple(version[:2]) < MIN_PYTHON:
        return f"abaixo de {'.'.join(map(str, MIN_PYTHON))}", False
    if tuple(version[:2]) > TESTED_PYTHON:
        return "versão não testada", True
    return "", True


def git_layout(git_root: Path) -> tuple[Path, Path, Path]:
    """``git.exe``, diretório do OpenSSH e ``ssh-keygen.exe`` do Git for Windows."""
    return (git_root / "cmd" / "git.exe", git_root / "usr" / "bin",
            git_root / "usr" / "bin" / "ssh-keygen.exe")


def record(root: Path, *, python: Path, python_version: str, git_root: Path, version: str,
           commit: str, now: datetime | None = None) -> Installation:
    """Confere o Git e o Mutagen da instalação e grava ``install.json`` (atômico)."""
    for name, value in (("pasta", root), ("python", python), ("git-root", git_root)):
        if not value.is_absolute():
            raise InstallError(f"{name}: caminho absoluto esperado ({value})")
    git, ssh_dir, keygen = git_layout(git_root)
    for path in (git, ssh_dir / "ssh.exe", keygen):
        if not path.is_file():
            raise InstallError(f"Git for Windows incompleto: {path} ausente")
    mutagen = pins.executable_path(root)
    if not mutagen.is_file():
        raise InstallError(f"Mutagen ausente: {mutagen}")
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {"format": INSTALL_FORMAT,
            "package": {"version": version, "commit": commit},
            "python": {"executable": str(python), "version": python_version},
            "git": {"root": str(git_root), "git": str(git), "ssh_dir": str(ssh_dir)},
            "mutagen": {"version": pins.MUTAGEN_VERSION, "executable": str(mutagen)},
            "installed_at": stamp}
    inst = parse(data, root)
    tmp = root / (INSTALL_FILE + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "utf-8")
    os.replace(tmp, root / INSTALL_FILE)
    return inst


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m tsm_client.install")
    sub = ap.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("record", help="grava install.json")
    rec.add_argument("--root", type=Path, required=True)
    rec.add_argument("--python", type=Path, required=True)
    rec.add_argument("--python-version", required=True)
    rec.add_argument("--git-root", type=Path, required=True)
    rec.add_argument("--version", required=True)
    rec.add_argument("--commit", required=True)
    args = ap.parse_args(argv)
    try:
        inst = record(args.root, python=args.python, python_version=args.python_version,
                      git_root=args.git_root, version=args.version, commit=args.commit)
    except (InstallError, OSError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    print(f"instalação registrada em {inst.path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
