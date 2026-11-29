"""Endereço e TLS do serve: bloco api da config, recusas antes de abrir a porta e o uvicorn."""

from __future__ import annotations

import json
import ssl
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI

from tsm_manager.config import (
    OPENSSL_POSIX,
    OPENSSL_WINDOWS,
    ApiConfig,
    ManagerConfigError,
    default_openssl,
    is_loopback,
    load_manager_config,
    valid_listen_host,
)
from tsm_manager.serving import (
    MIN_TLS,
    Listen,
    ListenError,
    build_server,
    load_tls,
    resolve_listen,
)

TLS_DIR = Path("/srv/ts/tls").resolve()
CERT, KEY = str(TLS_DIR / "server.crt"), str(TLS_DIR / "server.key")


def load(tmp_path: Path, api: object | None = None):
    raw = {"version": 2, "root": "srv", "shared_group": "tsm-readers",
           "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
           "projects": [{"id": "demo"}]}
    if api is not None:
        raw["api"] = api
    path = tmp_path / "manager.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return load_manager_config(path)


# ------------------------------------------------------------------ config


def test_api_is_optional_and_defaults_to_loopback_without_tls(tmp_path):
    api = load(tmp_path).api
    assert api == ApiConfig()
    assert (api.host, api.port, api.tls, api.tls_dir) == ("127.0.0.1", 8740, False, None)


def test_full_api_block(tmp_path):
    openssl = str(Path("/opt/openssl").resolve())
    api = load(tmp_path, {"host": "0.0.0.0", "port": 8443, "tls_cert": CERT, "tls_key": KEY,
                          "openssl": openssl}).api
    assert api == ApiConfig("0.0.0.0", 8443, Path(CERT), Path(KEY), openssl)
    assert api.tls and api.tls_dir == TLS_DIR


def test_loopback_with_tls_and_ipv6(tmp_path):
    assert load(tmp_path, {"host": "::1", "tls_cert": CERT, "tls_key": KEY}).api.tls
    assert load(tmp_path, {"host": "localhost"}).api.host == "localhost"


@pytest.mark.parametrize("api, fragment", [
    ({"host": "ts.example.net"}, "IP literal"),
    ({"host": 1}, "IP literal"),
    ({"host": "127.0.0.1\n"}, "IP literal"),
    ({"port": 0}, "port"),
    ({"port": 65536}, "port"),
    ({"port": "8443"}, "port"),
    ({"tls_cert": "server.crt", "tls_key": KEY}, "tls_cert"),
    ({"tls_cert": CERT}, "vão juntos"),
    ({"tls_key": KEY}, "vão juntos"),
    ({"tls_cert": CERT, "tls_key": str(Path("/outro/server.key").resolve())}, "mesmo diretório"),
    ({"tls_cert": CERT, "tls_key": CERT}, "diferentes"),
    ({"host": "0.0.0.0"}, "exige tls_cert"),
    ({"host": "192.0.2.10"}, "exige tls_cert"),
    ({"openssl": "openssl"}, "openssl"),
    ({"extra": 1}, "desconhecido"),
    ("0.0.0.0", "objeto"),
])
def test_invalid_api_block(tmp_path, api, fragment):
    with pytest.raises(ManagerConfigError, match=fragment):
        load(tmp_path, api)


def test_helpers():
    assert default_openssl(windows=True) == OPENSSL_WINDOWS
    assert default_openssl(windows=False) == OPENSSL_POSIX
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("nome")
    assert valid_listen_host("0.0.0.0") and valid_listen_host("localhost")
    assert not valid_listen_host("nome") and not valid_listen_host(None)


# ------------------------------------------------------------------ endereço


def test_command_line_has_precedence():
    api = ApiConfig("0.0.0.0", 8443, Path(CERT), Path(KEY))
    assert resolve_listen(api) == Listen("0.0.0.0", 8443, Path(CERT), Path(KEY))
    assert resolve_listen(api, "127.0.0.1", 18740).port == 18740
    assert resolve_listen(ApiConfig()).url == "http://127.0.0.1:8740"
    assert resolve_listen(api).url == "https://0.0.0.0:8443"
    assert Listen("::1", 1).url == "http://[::1]:1"


@pytest.mark.parametrize("host, port, fragment", [
    ("0.0.0.0", None, "com TLS"),
    ("192.0.2.10", None, "com TLS"),
    ("ts.example.net", None, "inválido"),
    (None, 0, "porta"),
    (None, 70000, "porta"),
])
def test_listen_refusals(host, port, fragment):
    with pytest.raises(ListenError, match=fragment):
        resolve_listen(ApiConfig(), host, port)


# ------------------------------------------------------------------ TLS


def test_load_tls_sets_the_minimum_version(test_certs):
    context = load_tls(Listen("127.0.0.1", 1, test_certs.cert, test_certs.key))
    assert context is not None and context.minimum_version == MIN_TLS == ssl.TLSVersion.TLSv1_2
    assert load_tls(Listen("127.0.0.1", 1)) is None


def test_load_tls_refusals(test_certs, tmp_path):
    with pytest.raises(ListenError, match="não corresponde|inválidos"):
        load_tls(Listen("127.0.0.1", 1, test_certs.cert, test_certs.other_key))
    with pytest.raises(ListenError, match="ausente.*tls init"):
        load_tls(Listen("127.0.0.1", 1, tmp_path / "x.crt", tmp_path / "x.key"))
    bad = tmp_path / "bad.crt"
    bad.write_text("lixo", encoding="ascii")
    with pytest.raises(ListenError, match="inválidos"):
        load_tls(Listen("127.0.0.1", 1, bad, test_certs.key))


def test_load_tls_unreadable(test_certs, monkeypatch):
    def deny(self, *a, **k):
        raise PermissionError(13, "negado", str(test_certs.key))

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", deny)
    with pytest.raises(ListenError, match="ilegível"):
        load_tls(Listen("127.0.0.1", 1, test_certs.cert, test_certs.key))


def test_build_server_with_tls(test_certs):
    server = build_server(FastAPI(), Listen("127.0.0.1", 18443, test_certs.cert,
                                            test_certs.key))
    cfg = server.config
    assert cfg.loaded and cfg.proxy_headers is False and cfg.server_header is False
    assert (cfg.host, cfg.port) == ("127.0.0.1", 18443)
    assert cfg.ssl.minimum_version == ssl.TLSVersion.TLSv1_2


def test_build_server_without_tls():
    server = build_server(FastAPI(), Listen("127.0.0.1", 18740))
    assert server.config.ssl is None and server.config.proxy_headers is False


def test_build_server_arguments_with_a_fake_uvicorn():
    seen = {}

    class FakeConfig:
        def __init__(self, app, **kw):
            seen.update(kw)
            self.ssl = None

        def load(self):
            seen["loaded"] = True

    class FakeServer:
        def __init__(self, config):
            self.config = config

    fake = SimpleNamespace(Config=FakeConfig, Server=FakeServer)
    build_server(object(), Listen("0.0.0.0", 8443, Path(CERT), Path(KEY)), uvicorn=fake)
    assert seen == {"host": "0.0.0.0", "port": 8443, "log_level": "warning",
                    "access_log": False, "proxy_headers": False, "server_header": False,
                    "ssl_certfile": CERT, "ssl_keyfile": KEY, "loaded": True}
