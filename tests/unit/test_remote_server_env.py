"""Leitura do ambiente da suíte do servidor instalado (``tests/remote``)."""

from __future__ import annotations

import pytest

from tests.remote.server_vm import expected_peer_ip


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
