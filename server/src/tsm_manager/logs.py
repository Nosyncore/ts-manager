"""Linhas de log do Manager na saída padrão do ``serve`` (journald pelo systemd do host).

Uma linha por registro: ``<UTC> <tipo> chave=valor …``.

- ``request``: uma por requisição concluída (IP do par TCP, método, caminho sem a query
  string, status e duração em ms). Nunca cabeçalhos, corpo nem query string: o token vai no
  cabeçalho e o convite no corpo.
- ``event``: um por evento de auditoria, só depois do commit da transação que o gravou
  (``Database.audit_sink``). Campos com nome de segredo ou de material longo saem como
  ``<omitido>``.

Valor só com ``[A-Za-z0-9._:/@+-]`` sai cru; os demais entre aspas, com escape JSON (quebra
de linha, aspas, caracteres de controle) e no máximo ``MAX_VALUE`` caracteres: um valor
vindo do cliente nunca quebra a linha nem forja outra.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, TextIO

MAX_VALUE = 200
REDACTED = "<omitido>"
REDACTED_FIELDS = frozenset({"token", "code", "signature", "private_key", "public_key"})
_SAFE_RE = re.compile(r"[A-Za-z0-9._:/@+-]+")
# Fora do alcance do escape do json.dumps: DEL, controles C1 e separadores de linha Unicode.
_EXTRA_CONTROL_RE = re.compile("[\x7f-\x9f  ]")

Write = Callable[[str], None]
Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(UTC)


def value(raw: Any) -> str:
    """Valor de um par ``chave=valor``: cru se seguro, senão entre aspas e escapado."""
    if raw is None:
        return "-"
    text = raw if isinstance(raw, str) else (
        json.dumps(raw, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if isinstance(raw, (dict, list, tuple)) else str(raw))
    if len(text) > MAX_VALUE:
        text = text[:MAX_VALUE - 1] + "…"
    elif _SAFE_RE.fullmatch(text):
        return text
    quoted = json.dumps(text, ensure_ascii=False)
    return _EXTRA_CONTROL_RE.sub(lambda m: f"\\u{ord(m.group()):04x}", quoted)


def line(kind: str, pairs: Iterable[tuple[str, Any]], *, now: Clock = utc_now) -> str:
    stamp = now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return " ".join([stamp, kind, *(f"{k}={value(v)}" for k, v in pairs)])


def request_line(ip: str, method: str, path: str, status: int | str, ms: float, *,
                 now: Clock = utc_now) -> str:
    return line("request", [("ip", ip), ("method", method), ("path", path),
                            ("status", status), ("ms", round(ms))], now=now)


def redact(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: REDACTED if k in REDACTED_FIELDS else v for k, v in fields.items()}


def event_line(record: dict[str, Any], *, now: Clock = utc_now) -> str:
    """Linha de um evento de auditoria (``Tx.insert_audit`` ou ``Store.audit``)."""
    return line("event", [("name", record.get("event")), ("project", record.get("project")),
                          ("user", record.get("user")), ("device", record.get("device")),
                          ("fields", redact(dict(record.get("fields") or {})))], now=now)


class LogWriter:
    """Escreve linhas inteiras num fluxo compartilhado por threads (uma trava, ``flush``)."""

    def __init__(self, out: TextIO) -> None:
        self.out = out
        self._lock = threading.Lock()

    def __call__(self, text: str) -> None:
        with self._lock:
            self.out.write(text + "\n")
            self.out.flush()

    def event(self, record: dict[str, Any]) -> None:
        self(event_line(record))


class RequestLog:
    """Middleware ASGI: uma linha ``request`` por requisição HTTP concluída."""

    def __init__(self, app: Any, write: Write, *,
                 clock: Callable[[], float] = time.monotonic, now: Clock = utc_now) -> None:
        self.app = app
        self.write = write
        self.clock = clock
        self.now = now

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        start = self.clock()
        status: int | None = None

        async def send_status(message: dict[str, Any]) -> None:
            nonlocal status
            if message.get("type") == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_status)
        except BaseException:
            status = status or 500
            raise
        finally:
            client = scope.get("client")
            ip = client[0] if client else "unknown"
            try:
                self.write(request_line(ip, str(scope.get("method", "-")),
                                        str(scope.get("path", "-")),
                                        status if status is not None else "-",
                                        (self.clock() - start) * 1000, now=self.now))
            except Exception:  # o log nunca muda a resposta
                pass
