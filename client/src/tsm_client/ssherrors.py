"""Ação seguinte para uma falha do ``ssh``, direta ou dentro do erro do Mutagen.

O Mutagen repete o stderr do ``ssh`` em ``(error output: …)``; os textos reconhecidos são os
do OpenSSH:

- chave do dispositivo recusada (``Permission denied (publickey)``, conta expirada) → o
  estado do dispositivo no Manager (``tsm whoami``);
- chave de host diferente da gravada (``REMOTE HOST IDENTIFICATION HAS CHANGED``,
  ``Host key verification failed``) → atualizar a conexão pelo ``tsm bind``;
- sem conexão (recusada, sem resposta, sem rota, nome não resolvido) → endereço e porta
  tentados e ``tsm doctor``.

Texto não reconhecido: nenhuma ação (o erro original continua sendo mostrado).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

KEY_REFUSED = "key"
HOST_KEY = "host_key"
NO_CONNECTION = "connection"

_HOST_KEY_TEXTS = ("REMOTE HOST IDENTIFICATION HAS CHANGED", "Host key verification failed")
_KEY_TEXTS = ("Permission denied (publickey", "account has expired")
_CONNECTION_TEXTS = ("Connection refused", "Connection timed out", "Operation timed out",
                     "No route to host", "Network is unreachable",
                     "Could not resolve hostname")
_CONNECT_RE = re.compile(r"connect to host (\S+) port (\d+): ([^)\r\n]+)")
_RESOLVE_RE = re.compile(r"Could not resolve hostname ([^:\s]+): ([^)\r\n]+)")


@dataclass(frozen=True)
class SshProblem:
    kind: str
    hint: str


def classify_ssh(text: str | None, project: str | None = None) -> SshProblem | None:
    if not text:
        return None
    if any(t in text for t in _HOST_KEY_TEXTS):
        target = f"'tsm bind --project {project or '<projeto>'}'"
        return SshProblem(HOST_KEY, "a chave de host do servidor não é a recebida do Manager: "
                                    f"atualize com {target}; se persistir, avise o "
                                    "administrador")
    if any(t in text for t in _KEY_TEXTS):
        return SshProblem(KEY_REFUSED, "o servidor recusou a chave deste dispositivo: confira "
                                       "o estado com 'tsm whoami'")
    if any(t in text for t in _CONNECTION_TEXTS):
        m = _CONNECT_RE.search(text)
        if m:
            where, reason = f"{m.group(1)}:{m.group(2)}", m.group(3).strip()
        else:
            r = _RESOLVE_RE.search(text)
            where, reason = (r.group(1), r.group(2).strip()) if r else ("o servidor", "")
        detail = f" ({reason})" if reason else ""
        return SshProblem(NO_CONNECTION, f"sem conexão SSH com {where}{detail}: confira a rede "
                                         "e rode 'tsm doctor'")
    return None


def ssh_hint(text: str | None, project: str | None = None) -> str | None:
    problem = classify_ssh(text, project)
    return problem.hint if problem else None
