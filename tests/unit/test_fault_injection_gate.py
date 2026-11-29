"""Falhas injetadas só valem em testes: ``test_faults`` exige ``TSM_TEST_FAULTS=1``."""

from __future__ import annotations

import json

import pytest

from tsm_manager import cli
from tsm_manager.config import ManagerConfigError, load_manager_config, parse_manager_config
from tsm_manager.faults import Faults


def config(tmp_path, *, faults: bool = True):
    p = tmp_path / "manager.json"
    p.write_text(json.dumps({
        "version": 2, "root": "srv", "shared_group": "tsm-readers", "workspace_group": "tsm-ws",
        "provisioner": {"mode": "local"}, "projects": [{"id": "demo"}],
        "test_faults": faults}), encoding="utf-8")
    return p


@pytest.mark.parametrize("environ", [{}, {"TSM_TEST_FAULTS": "0"},
                                     {"TSM_TEST_FAULTS": "true"}, {"TSM_TEST_FAULTS": ""},
                                     {"TSM_MANAGER_FAULTS": '{"crash": "after_stage"}'}])
def test_config_with_faults_refused_outside_tests(tmp_path, environ):
    with pytest.raises(ManagerConfigError, match=r"test_faults: só vale em testes "
                                                 r"\(TSM_TEST_FAULTS=1"):
        load_manager_config(config(tmp_path), environ=environ)


def test_config_with_faults_accepted_with_the_variable(tmp_path):
    cfg = load_manager_config(config(tmp_path), environ={"TSM_TEST_FAULTS": "1"})
    assert cfg.test_faults is True


def test_config_without_faults_ignores_the_variable(tmp_path):
    assert load_manager_config(config(tmp_path, faults=False), environ={}).test_faults is False


def test_parsed_config_follows_the_same_rule(tmp_path):
    data = json.loads(config(tmp_path).read_text(encoding="utf-8"))
    with pytest.raises(ManagerConfigError, match="test_faults"):
        parse_manager_config(tmp_path / "outro.json", data, environ={})
    assert parse_manager_config(tmp_path / "outro.json", data,
                                environ={"TSM_TEST_FAULTS": "1"}).test_faults


def test_process_environment_is_the_default(tmp_path, monkeypatch):
    monkeypatch.delenv("TSM_TEST_FAULTS", raising=False)
    with pytest.raises(ManagerConfigError, match="test_faults"):
        load_manager_config(config(tmp_path))
    monkeypatch.setenv("TSM_TEST_FAULTS", "1")
    assert load_manager_config(config(tmp_path)).test_faults


def test_every_command_refuses_the_config_with_code_2(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("TSM_TEST_FAULTS", raising=False)
    path = str(config(tmp_path))
    for argv in (["migrate", "--config", path], ["serve", "--config", path],
                 ["verify", "--config", path], ["recover", "--config", path]):
        assert cli.run(argv) == cli.EXIT_CONFIG, argv
        assert "config.test_faults" in capsys.readouterr().err


FAULT = {"TSM_MANAGER_FAULTS": '{"crash": "before_update_ref", "delay_per_file": 0.5}'}


def test_faults_need_the_flag_and_the_variable():
    assert Faults.from_env(True, {**FAULT, "TSM_TEST_FAULTS": "1"}).crash == "before_update_ref"
    assert Faults.from_env(True, FAULT).crash is None
    assert Faults.from_env(True, FAULT).delay_per_file == 0
    assert Faults.from_env(False, {**FAULT, "TSM_TEST_FAULTS": "1"}).crash is None
    assert Faults.from_env(True, {"TSM_TEST_FAULTS": "1"}).crash is None
