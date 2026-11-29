"""Validadores recusam um fim de linha no valor; nenhuma expressão é ancorada com ``$``.

Com ``re.match`` e uma expressão terminada em ``$``, um ``"\\n"`` final passaria, pois o
``$`` também casa antes da quebra final. As validações usam ``fullmatch``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests.unit.client_fakes import DEVICE_ID, SERVER_ID, fake_key
from tests.unit.test_client_sshconfig import data, parse
from tsm_client.adapters.manager import ManagerProtocolError
from tsm_client.config import HomeConfig
from tsm_client.identity import valid_id
from tsm_client.sshconfig import ConnectionConfigError
from tsm_client.sshconfig import valid_host as client_valid_host
from tsm_common.authmsg import is_nonce, parse_expires
from tsm_common.rules import ProjectRules, RulesError
from tsm_common.sshkeys import is_fingerprint
from tsm_manager.config import ManagerConfigError, load_manager_config
from tsm_manager.config import valid_host as manager_valid_host
from tsm_manager.db.migrate import MigrationError, load_migrations
from tsm_manager.provisioning.provisioner import LocalProvisioner, ProvisionError
from tsm_manager.store import Store

REPO = Path(__file__).resolve().parents[2]
KEY_FILE = str(Path("/etc/ssh/k.pub").resolve())
SOURCES = [*sorted((REPO / "server" / "src").rglob("*.py")),
           *sorted((REPO / "client" / "src").rglob("*.py")),
           *sorted((REPO / "common" / "src").rglob("*.py")),
           REPO / "server" / "helper" / "tsm-provision",
           REPO / "server" / "helper" / "tsm-ssh-gate",
           REPO / "deploy" / "server" / "tsm-entrypoint"]
# re.compile/match/search/fullmatch com literal cujo último caractere é um "$" sem escape
_ANCHORED = re.compile(r"""re\.(?:compile|match|search|fullmatch)\(\s*r?f?(["'])(?:(?!\1).)*"""
                       r"""(?<!\\)\$\1""")


def test_no_validation_pattern_is_anchored_with_dollar():
    found = []
    for path in SOURCES:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _ANCHORED.search(line):
                found.append(f"{path.relative_to(REPO)}:{no}: {line.strip()}")
    assert found == []


def test_the_scan_detects_the_old_form():
    assert _ANCHORED.search('X = re.compile(r"^[a-z]+$")')
    assert _ANCHORED.search("m = re.match(r'^a$', v)")
    assert not _ANCHORED.search('X = re.compile(r"[a-z]+")')
    assert not _ANCHORED.search(r'X = re.compile(r"preço em \$")')


# ------------------------------------------------------------------ Manager


def _manager_config(tmp_path: Path, **over) -> Path:
    raw = {"version": 2, "root": "srv", "shared_group": "tsm-readers",
           "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
           "projects": [{"id": "demo"}]}
    raw.update(over)
    path = tmp_path / "manager.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


@pytest.mark.parametrize("make", [
    lambda v: {"projects": [{"id": "demo" + v}]},
    lambda v: {"shared_group": "tsm-readers" + v},
    lambda v: {"workspace_group": "tsm-ws" + v},
    lambda v: {"provisioner": {"mode": "local", "manager_group": "tsm-manager" + v}},
    lambda v: {"ssh": {"host": "ts.example.net" + v, "host_key_files": [KEY_FILE]}},
])
def test_manager_config_refuses_a_trailing_newline(tmp_path, make):
    load_manager_config(_manager_config(tmp_path, **make("")))
    with pytest.raises(ManagerConfigError):
        load_manager_config(_manager_config(tmp_path, **make("\n")))


def test_manager_host_validation():
    assert manager_valid_host("ts.example.net")
    assert not manager_valid_host("ts.example.net\n")
    assert not manager_valid_host("ts\n.example.net")


def test_migration_file_names():
    assert load_migrations({"0001_init.sql": "SELECT 1;"})
    with pytest.raises(MigrationError):
        load_migrations({"0001_init.sql\n": "SELECT 1;"})


def test_local_provisioner_names(tmp_path):
    provisioner = LocalProvisioner(tmp_path)
    for account, project in (("tsm-d-0123456789ab\n", "demo"), ("tsm-d-0123456789ab", "demo\n")):
        with pytest.raises(ProvisionError) as exc:
            provisioner.create_device(account, project, 20000, fake_key(1))
        assert "inválid" in str(exc.value)


def test_idempotency_keys():
    assert Store.valid_key("abcdefgh-1234")
    assert not Store.valid_key("abcdefgh-1234\n")


# ------------------------------------------------------------------ Client


def test_connection_config_refuses_trailing_newlines():
    workspace = "/srv/ts/projects/demo/workspaces/tsm-d-0123456789ab/tree"
    parse(data())  # a base é válida
    for d in (data(user="tsm-d-0123456789ab\n", workspace=workspace),
              data(group="tsm-ws\n"),
              data(binding="b-0123456789abcdef0123\n"),
              data(host="ts.example.net\n")):
        with pytest.raises(ConnectionConfigError):
            parse(d)
    with pytest.raises(ConnectionConfigError):
        client_valid_host("ts.example.net\n")


def test_home_config_and_ids():
    base = {"version": 3, "manager": {"url": "http://127.0.0.1:8740", "server_id": SERVER_ID},
            "device": {"id": DEVICE_ID, "fingerprint": "SHA256:" + "A" * 43},
            "mutagen": {}, "bindings": [{"id": "b-1", "project_id": "demo",
                                         "local": str(Path.cwd()), "cache": str(Path.cwd())}]}
    HomeConfig.from_dict(base)
    bad = json.loads(json.dumps(base))
    bad["manager"]["server_id"] = SERVER_ID + "\n"
    with pytest.raises(ValueError):
        HomeConfig.from_dict(bad)
    assert valid_id("abc-1", "id") == "abc-1"
    with pytest.raises(ManagerProtocolError):
        valid_id("abc-1\n", "id")


# ------------------------------------------------------------------ common


def test_common_validators():
    nonce = "A" * 43
    assert is_nonce(nonce) and not is_nonce(nonce + "\n")
    fingerprint = "SHA256:" + "A" * 43
    assert is_fingerprint(fingerprint) and not is_fingerprint(fingerprint + "\n")
    parse_expires("2026-11-29T12:00:00Z")
    with pytest.raises(ValueError):
        parse_expires("2026-11-29T12:00:00Z\n")
    with pytest.raises(RulesError):
        ProjectRules.from_dict({"allow": ["data/\n"]})
