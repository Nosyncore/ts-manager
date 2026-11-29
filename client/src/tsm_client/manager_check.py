"""Linhas do ``tsm doctor`` sobre o Manager: URL, CA, TLS e ``/health``.

O handshake é feito à parte, com o mesmo contexto do transporte (só a CA do ``config.json``,
ou as do sistema sem ela), para mostrar versão, nomes do certificado e validade; a falha
traz o mesmo motivo e a mesma ação das recusas de TLS do ``tsm``.
"""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from tsm_client.adapters.manager import (
    ManagerClient,
    ManagerProtocolError,
    ManagerTlsRefused,
    ManagerUnavailable,
    ca_description,
    tls_refusal,
)

WARN_DAYS = 30
Line = tuple[str, str, bool]


@dataclass(frozen=True)
class TlsPeer:
    version: str
    names: tuple[str, ...]
    not_after: str


def probe_tls(url: str, ca_file: Path | None, timeout: float = 5.0) -> TlsPeer:
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    with socket.create_connection((host, port), timeout=timeout) as raw, \
            context.wrap_socket(raw, server_hostname=host) as conn:
        cert = conn.getpeercert() or {}
        names = tuple(str(v) for _, v in cert.get("subjectAltName", ()))
        return TlsPeer(conn.version() or "?", names, str(cert.get("notAfter", "")))


Probe = Callable[[str, Path | None], TlsPeer]


def manager_lines(url: str, ca_file: Path | None, client: ManagerClient, *,
                  probe: Probe = probe_tls, now: Callable[[], float] = time.time
                  ) -> list[Line]:
    lines: list[Line] = [("manager", url, True)]
    if url.startswith("https://"):
        lines.append(("ca", ca_description(ca_file), True))
        lines.append(_tls_line(url, ca_file, probe, now))
    try:
        resp = client.health()
    except (ManagerUnavailable, ManagerTlsRefused, ManagerProtocolError) as exc:
        lines.append(("health", str(exc), False))
    else:
        lines.append(("health", "ok" if resp.ok else f"HTTP {resp.http_status}", resp.ok))
    return lines


def _tls_line(url: str, ca_file: Path | None, probe: Probe, now: Callable[[], float]) -> Line:
    try:
        peer = probe(url, ca_file)
    except ssl.SSLError as exc:
        return ("tls", str(tls_refusal(url, exc, ca_file)), False)
    except OSError as exc:
        return ("tls", f"sem conexão com o Manager em {url}: {exc}", False)
    try:
        days = int((ssl.cert_time_to_seconds(peer.not_after) - now()) // 86_400)
    except ValueError:
        return ("tls", f"{peer.version}; validade ilegível: {peer.not_after!r}", False)
    text = f"{peer.version}, {', '.join(peer.names) or 'sem SAN'}, válido até " \
           f"{peer.not_after} ({days} dia(s))"
    if days < WARN_DAYS:
        text += "; vence em breve: avise o administrador (tsm-manager tls renew)"
    return ("tls", text, True)
