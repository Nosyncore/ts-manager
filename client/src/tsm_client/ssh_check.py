"""Linhas do ``tsm doctor`` sobre o SSH de cada vínculo: porta, chave de host e Manager.

- ``ssh <vínculo>``: o ``ssh`` que o Mutagen usa, com o ``HOME`` gerenciado (mesmo alias e
  mesmo ``known_hosts``) e a autenticação desligada. ``Permission denied`` prova que a porta
  respondeu e que a chave de host confere; a chave do dispositivo não é usada e nada chega
  ao gate do servidor.
- ``chave de host <vínculo>``: a ``/connection/config`` atual (com a sessão do dispositivo)
  comparada com a gravada no ``<home>``: host, porta e chaves de host.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from tsm_client.login import IdentityPending, IdentityRefused
from tsm_client.sshconfig import Connection, parse_connection
from tsm_client.ssherrors import ssh_hint

CONNECT_TIMEOUT_S = 10
PROBE_OPTIONS = ("-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                 "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
                 "-o", "KbdInteractiveAuthentication=no", "-o", "IdentitiesOnly=yes",
                 "-o", f"ConnectTimeout={CONNECT_TIMEOUT_S}")
Line = tuple[str, str, bool]


@dataclass(frozen=True)
class SshResult:
    returncode: int
    stderr: str


SshRun = Callable[[Sequence[str], Mapping[str, str]], SshResult]


def run_ssh(argv: Sequence[str], env: Mapping[str, str]) -> SshResult:
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    try:
        proc = subprocess.run(list(argv), env=dict(env), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=CONNECT_TIMEOUT_S + 20,
                              stdin=subprocess.DEVNULL, creationflags=flags, check=False)
    except subprocess.TimeoutExpired:
        return SshResult(255, "ssh: sem resposta (tempo esgotado)")
    except OSError as exc:
        return SshResult(255, f"ssh: {exc}")
    return SshResult(proc.returncode, proc.stderr)


def probe_argv(ssh: Path, conn: Connection) -> list[str]:
    return [str(ssh), *PROBE_OPTIONS, conn.alias, "true"]


def probe_env(ssh_home: Path, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Ambiente do ``ssh`` como o do Mutagen: ``HOME`` gerenciado, sem agente de chaves."""
    env = {k: v for k, v in (os.environ if base is None else base).items()
           if not k.upper().startswith("MUTAGEN_") and k != "SSH_AUTH_SOCK"}
    env["HOME"] = str(ssh_home)
    return env


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.replace("\r", "\n").splitlines() if ln.strip()]
    return lines[-1] if lines else "sem saída"


def probe_line(conn: Connection, ssh: Path, ssh_home: Path, run: SshRun = run_ssh,
               base_env: Mapping[str, str] | None = None) -> Line:
    label = f"ssh {conn.binding_id}"
    r = run(probe_argv(ssh, conn), probe_env(ssh_home, base_env))
    if r.returncode == 255 and "Permission denied" in r.stderr:
        return (label, f"porta {conn.host}:{conn.port} aberta, chave de host confere", True)
    hint = ssh_hint(r.stderr, conn.project_id)
    return (label, hint or f"{conn.host}:{conn.port}: {_last_line(r.stderr)}", False)


Fetch = Callable[[str], object]


def host_key_line(conn: Connection, fetch: Fetch, *, server_id: str, device_id: str) -> Line:
    """``fetch(projeto)`` devolve o corpo da ``/connection/config`` ou levanta a recusa."""
    label = f"chave de host {conn.binding_id}"
    try:
        body = fetch(conn.project_id)
        current = parse_connection(body, server_id=server_id, device_id=device_id,
                                   project_id=conn.project_id)
    except Exception as exc:  # recusa de identidade, TLS, Manager inacessível, resposta
        text = str(exc) or type(exc).__name__
        if isinstance(exc, (IdentityRefused, IdentityPending)):
            text += "; confira com 'tsm whoami'"
        return (label, text, False)
    if (current.host, current.port, set(current.host_keys)) != \
            (conn.host, conn.port, set(conn.host_keys)):
        return (label, f"o Manager anuncia outro endereço ou outra chave "
                       f"({current.host}:{current.port}): rode 'tsm bind --project "
                       f"{conn.project_id}'", False)
    return (label, f"igual à do Manager ({len(conn.host_keys)} chave(s))", True)
