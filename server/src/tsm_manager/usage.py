"""Uso de disco dos workspaces: medição na manutenção, aviso acima de um limite.

Não há quota: um workspace grande só gera aviso (linha de log, ``/admin/devices`` e
``tsm admin devices list``). A medição percorre o ``tree/`` de cada vínculo com
``os.scandir`` sem seguir links e sem abrir arquivos (só os metadados de cada entrada);
diretórios que o Manager não lê são contados à parte. O resultado fica em memória.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tsm_manager.db.connection import ts, utcnow
from tsm_manager.logs import line

if TYPE_CHECKING:
    from tsm_manager.services import Manager

MEASURE_EVERY_ROUNDS = 6  # com a manutenção a cada 10 min: uma medição por hora


@dataclass(frozen=True)
class TreeUsage:
    bytes: int = 0
    files: int = 0
    unreadable: int = 0


def measure_tree(root: Path) -> TreeUsage:
    total = files = unreadable = 0
    pending = [str(root)]
    while pending:
        path = pending.pop()
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable += 1
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                elif entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
                    files += 1
            except OSError:
                unreadable += 1
    return TreeUsage(total, files, unreadable)


@dataclass(frozen=True)
class WorkspaceUsage:
    device_id: str
    project_id: str
    account: str
    usage: TreeUsage
    limit: int
    measured_at: str

    @property
    def over_limit(self) -> bool:
        return self.usage.bytes > self.limit

    def view(self) -> dict[str, Any]:
        return {"bytes": self.usage.bytes, "files": self.usage.files,
                "unreadable": self.usage.unreadable, "limit": self.limit,
                "over_limit": self.over_limit, "measured_at": self.measured_at}


class UsageMonitor:
    """Última medição de cada workspace, por dispositivo."""

    def __init__(self, manager: Manager, *, clock: Callable[[], datetime] = utcnow,
                 measure: Callable[[Path], TreeUsage] = measure_tree) -> None:
        self.manager = manager
        self.clock = clock
        self.measure = measure
        self._lock = threading.Lock()
        self._last: dict[str, WorkspaceUsage] = {}

    def get(self, device_id: str) -> WorkspaceUsage | None:
        with self._lock:
            return self._last.get(device_id)

    def run(self) -> list[str]:
        """Mede todos os workspaces vinculados; devolve as linhas de log."""
        limit = self.manager.cfg.workspace_warn_bytes
        results: dict[str, WorkspaceUsage] = {}
        with self.manager.identity.repo.read() as tx:
            bindings = tx.list_bindings()
        for b in bindings:
            svc = self.manager.projects.get(b.project_id)
            if svc is None:
                continue
            usage = self.measure(svc.layout.sync_root(b.workspace))
            results[b.device_id] = WorkspaceUsage(b.device_id, b.project_id, b.workspace,
                                                  usage, limit, ts(self.clock()))
        with self._lock:
            self._last = results
        lines = [line("workspace_usage", [("device", w.device_id), ("project", w.project_id),
                                          ("account", w.account), ("bytes", w.usage.bytes),
                                          ("files", w.usage.files),
                                          ("unreadable", w.usage.unreadable),
                                          ("limit", limit)])
                 for w in results.values() if w.over_limit]
        largest = max((w.usage.bytes for w in results.values()), default=0)
        lines.append(line("workspace_usage_summary",
                          [("workspaces", len(results)),
                           ("over_limit", sum(w.over_limit for w in results.values())),
                           ("largest_bytes", largest), ("limit", limit)]))
        return lines
