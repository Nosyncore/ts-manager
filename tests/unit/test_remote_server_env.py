"""Leitura do ambiente da suíte do servidor instalado (``tests/remote``)."""

from __future__ import annotations

import pytest

from tests.remote.server_vm import (
    ApiClient,
    expected_peer_ip,
    load_enabled,
    traffic_bytes,
)

MIB = 1024 * 1024


@pytest.mark.parametrize("environ, expected", [
    ({}, None),
    ({"TSM_REMOTE_SERVER_PEER_IP": ""}, None),
    ({"TSM_REMOTE_SERVER_PEER_IP": "  "}, None),
    ({"TSM_REMOTE_SERVER_PEER_IP": "198.51.100.23"}, "198.51.100.23"),
    ({"TSM_REMOTE_SERVER_PEER_IP": " 198.51.100.23 51514 22\n"}, "198.51.100.23"),
    ({"TSM_REMOTE_SERVER_PEER_IP": "2001:db8::0:1"}, "2001:db8::1"),
])
def test_expected_peer_ip(environ, expected):
    assert expected_peer_ip(environ) == expected


@pytest.mark.parametrize("value", ["meu-pc", "198.51.100.300", "198.51.100.23:22"])
def test_expected_peer_ip_refuses_what_is_not_an_address(value):
    with pytest.raises(ValueError, match="TSM_REMOTE_SERVER_PEER_IP"):
        expected_peer_ip({"TSM_REMOTE_SERVER_PEER_IP": value})


@pytest.mark.parametrize("environ, expected", [
    ({}, False),
    ({"TSM_REMOTE_SERVER_LOAD": ""}, False),
    ({"TSM_REMOTE_SERVER_LOAD": "0"}, False),
    ({"TSM_REMOTE_SERVER_LOAD": " 1 "}, True),
])
def test_load_enabled(environ, expected):
    assert load_enabled(environ) is expected


@pytest.mark.parametrize("value", ["sim", "true", "2"])
def test_load_enabled_refuses_other_values(value):
    with pytest.raises(ValueError, match="TSM_REMOTE_SERVER_LOAD"):
        load_enabled({"TSM_REMOTE_SERVER_LOAD": value})


@pytest.mark.parametrize("environ, expected", [
    ({}, 50 * MIB),
    ({"TSM_REMOTE_SERVER_TRAFFIC_MB": ""}, 50 * MIB),
    ({"TSM_REMOTE_SERVER_TRAFFIC_MB": "5"}, 5 * MIB),
    ({"TSM_REMOTE_SERVER_TRAFFIC_MB": "90"}, 90 * MIB),
])
def test_traffic_bytes(environ, expected):
    assert traffic_bytes(environ) == expected


@pytest.mark.parametrize("value", ["0", "91", "-5", "5.5", "cinco"])
def test_traffic_bytes_refuses_out_of_range(value):
    with pytest.raises(ValueError, match="TSM_REMOTE_SERVER_TRAFFIC_MB"):
        traffic_bytes({"TSM_REMOTE_SERVER_TRAFFIC_MB": value})


@pytest.mark.parametrize("api, host, port", [
    ("https://198.51.100.23", "198.51.100.23", 443),
    ("https://127.0.0.1:8443", "127.0.0.1", 8443),
])
def test_api_client_address(api, host, port):
    client = ApiClient(api, None)  # type: ignore[arg-type]
    assert (client.host, client.port) == (host, port)


@pytest.mark.parametrize("api", ["http://198.51.100.23", "https://", "198.51.100.23"])
def test_api_client_refuses_what_is_not_https(api):
    with pytest.raises(ValueError, match="https://"):
        ApiClient(api, None)  # type: ignore[arg-type]
