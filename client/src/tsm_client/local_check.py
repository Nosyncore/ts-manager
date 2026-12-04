"""Linhas locais do ``tsm doctor``: Python, instalação, ``ssh-keygen``, ``git`` e a ACL da
chave do dispositivo. Nenhuma faz rede; todas valem antes do ``tsm enroll``.

A ACL importa porque o OpenSSH do Git for Windows não confere a permissão da chave (vê todo
arquivo como ``0644``): a única barreira é a ACL só do usuário aplicada pelo ``tsm``.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from pathlib import Path

from tsm_client import install
from tsm_client.adapters.acl import AclError, current_user_sid, file_sddl, parse_dacl
from tsm_client.adapters.git import GitUnavailable, find_git
from tsm_client.adapters.mutagen.runner import tool_version

Line = tuple[str, str, bool]
VersionReader = Callable[[Path, str], str]

MIN_OPENSSH = (8, 1)  # ssh-keygen -Y sign (login do dispositivo)
_OPENSSH_RE = re.compile(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)")


def python_line(version: tuple[int, ...] = tuple(sys.version_info[:3]),
                executable: str = sys.executable) -> Line:
    text = ".".join(map(str, version[:3]))
    note, ok = install.python_note(version)
    return ("python", f"{text} ({executable})" + (f": {note}" if note else ""), ok)


def install_line(loader: Callable[[], install.Installation | None] = install.current) -> Line:
    try:
        inst = loader()
    except install.InstallError as exc:
        return ("instalação", str(exc), False)
    if inst is None:
        return ("instalação", "sem install.json (repositório ou ambiente de desenvolvimento)",
                True)
    return ("instalação", f"{inst.root} ({inst.version}, commit {inst.commit}, "
                          f"{inst.installed_at})", True)


def openssh_version(text: str) -> tuple[int, int] | None:
    m = _OPENSSH_RE.search(text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def keygen_line(ssh_dir: Path, version: VersionReader = tool_version) -> Line:
    keygen = ssh_dir / ("ssh-keygen.exe" if (ssh_dir / "ssh-keygen.exe").exists()
                        else "ssh-keygen")
    if not keygen.is_file():
        return ("ssh-keygen", f"ausente: {keygen}", False)
    ssh = ssh_dir / ("ssh.exe" if (ssh_dir / "ssh.exe").exists() else "ssh")
    text = version(ssh, "-V")
    found = openssh_version(text)
    if found is None:
        return ("ssh-keygen", f"{keygen} (versão do OpenSSH desconhecida: {text})", False)
    minimum = ".".join(map(str, MIN_OPENSSH))
    if found < MIN_OPENSSH:
        return ("ssh-keygen", f"{keygen} ({text}): OpenSSH {minimum} ou mais novo é "
                              "necessário (ssh-keygen -Y sign)", False)
    return ("ssh-keygen", f"{keygen} ({text})", True)


def git_line(configured: str | None, version: VersionReader = tool_version,
             finder: Callable[[str | None], str] = find_git) -> Line:
    try:
        git = finder(configured)
    except GitUnavailable as exc:
        return ("git", str(exc), False)
    except install.InstallError as exc:
        return ("git", str(exc), False)
    text = version(Path(git), "--version")
    return ("git", f"{git} ({text})", text.startswith("git version"))


def local_lines(ssh_dir: Path, git: str | None,
                key: Path | None) -> tuple[list[Line], list[Line]]:
    """Linhas locais do ``doctor``: as de antes das do Mutagen (Python, instalação) e as de
    depois (``ssh-keygen``, ``git`` e, com dispositivo, a ACL da chave)."""
    tail = [keygen_line(ssh_dir), git_line(git)]
    if key is not None:
        tail.append(key_acl_line(key))
    return [python_line(), install_line()], tail


def key_acl_line(key: Path, *, platform: str = sys.platform,
                 sddl: Callable[[Path], str] = file_sddl,
                 user_sid: Callable[[], str] = current_user_sid,
                 mode: Callable[[Path], int] = lambda p: os.stat(p).st_mode) -> Line:
    """Chave do dispositivo só do usuário: DACL protegida com só o SID dele (Windows) ou
    modo sem acesso de grupo e outros (POSIX)."""
    label = "chave do dispositivo"
    if not key.is_file():
        return (label, f"ausente: {key}", False)
    if platform != "win32":
        bits = mode(key) & 0o777
        ok = bits & 0o077 == 0
        return (label, f"{key} (modo {bits:04o})" if ok else
                f"{key} (modo {bits:04o}): acessível a outros; rode 'chmod 600 {key}'", ok)
    try:
        protected, trustees = parse_dacl(sddl(key))
        sid = user_sid()
    except AclError as exc:
        return (label, str(exc), False)
    others = sorted({t for t in trustees if t != sid})
    if protected and not others and sid in trustees:
        return (label, f"{key} (acesso só do usuário)", True)
    reasons = []
    if not protected:
        reasons.append("herda permissões da pasta")
    if others:
        reasons.append(f"outros com acesso: {', '.join(others)}")
    if sid not in trustees:
        reasons.append("sem entrada do usuário")
    return (label, f"{key}: {'; '.join(reasons)}. O OpenSSH do Git for Windows não confere a "
                   f"permissão da chave; restrinja com: icacls \"{key}\" /inheritance:r "
                   f"/grant:r *{sid}:F", False)
