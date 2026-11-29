"""Como o ``serve`` escuta: endereço, TLS e o servidor ``uvicorn``.

- Endereço e porta vêm de ``api`` na config; ``--host``/``--port`` têm precedência.
- Fora do loopback, só com TLS (``api.tls_cert``/``tls_key``); a recusa vem antes de abrir a
  porta e antes de qualquer manutenção.
- Com TLS, o certificado e a chave são carregados antes da subida (arquivo ilegível ou chave
  trocada param o ``serve``), e o contexto do ``uvicorn`` recebe TLS 1.2 como versão mínima:
  o padrão do contexto segue a política do OpenSSL do sistema.
- ``proxy_headers=False``: o IP da auditoria e do rate limit é sempre o par da conexão TCP;
  ``X-Forwarded-For`` e ``Forwarded`` são ignorados. ``server_header=False``: a resposta não
  diz qual servidor HTTP atende.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tsm_manager.config import ApiConfig, is_loopback, valid_listen_host

MIN_TLS = ssl.TLSVersion.TLSv1_2


class ListenError(ValueError):
    """Endereço ou TLS da API recusados antes de abrir a porta."""


@dataclass(frozen=True)
class Listen:
    host: str
    port: int
    cert: Path | None = None
    key: Path | None = None

    @property
    def tls(self) -> bool:
        return self.cert is not None

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}"


def resolve_listen(api: ApiConfig, host: str | None = None, port: int | None = None) -> Listen:
    """Endereço efetivo (linha de comando sobre a config), conferido."""
    host = api.host if host is None else host
    port = api.port if port is None else port
    if not valid_listen_host(host):
        raise ListenError(f"endereço da API inválido: {host!r} (IP literal ou localhost)")
    if not 1 <= port <= 65_535:
        raise ListenError(f"porta da API inválida: {port}")
    if not api.tls and not is_loopback(host):
        raise ListenError(f"a API só escuta em {host} com TLS (api.tls_cert e api.tls_key "
                          "na config)")
    return Listen(host, port, api.tls_cert, api.tls_key)


def load_tls(listen: Listen) -> ssl.SSLContext | None:
    """Carrega certificado e chave como o ``serve`` fará; recusa antes de abrir a porta."""
    if listen.cert is None or listen.key is None:
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MIN_TLS
    try:
        context.load_cert_chain(listen.cert, listen.key)
    except FileNotFoundError as exc:
        raise ListenError(f"arquivo TLS ausente: {exc.filename}; gere com "
                          "'tsm-manager tls init'") from exc
    except PermissionError as exc:
        raise ListenError(f"arquivo TLS ilegível: {exc.filename}") from exc
    except (ssl.SSLError, OSError) as exc:
        raise ListenError(f"certificado ou chave TLS inválidos ({listen.cert}, {listen.key}): "
                          f"{getattr(exc, 'reason', None) or exc}") from exc
    return context


def build_server(app: Any, listen: Listen, *, uvicorn: Any = None) -> Any:
    """``uvicorn.Server`` pronto para ``run()``, com a config já carregada."""
    if uvicorn is None:
        import uvicorn as _uvicorn

        uvicorn = _uvicorn
    tls: dict[str, str] = {}
    if listen.cert is not None and listen.key is not None:
        tls = {"ssl_certfile": str(listen.cert), "ssl_keyfile": str(listen.key)}
    config = uvicorn.Config(app, host=listen.host, port=listen.port, log_level="warning",
                            access_log=False, proxy_headers=False, server_header=False, **tls)
    config.load()  # o Server não recarrega uma config já carregada
    if config.ssl is not None:
        config.ssl.minimum_version = MIN_TLS
    return uvicorn.Server(config)
