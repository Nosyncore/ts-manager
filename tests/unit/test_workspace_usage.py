"""Uso de disco dos workspaces: medição, aviso acima do limite, API e listagem do admin."""

from __future__ import annotations

import json
import os

import pytest

from tests.unit.api_env import ApiEnv, bearer, write_v2_config
from tests.unit.test_cli_identity import Cli
from tsm_client.cli import EXIT_OK, _size
from tsm_manager.config import ManagerConfigError, load_manager_config
from tsm_manager.startup import Maintenance
from tsm_manager.usage import TreeUsage, UsageMonitor, measure_tree

MIB = 1024 ** 2


# ---------------------------------------------------------------- medição


def test_measure_counts_nested_files_and_ignores_directories_sizes(tmp_path):
    (tmp_path / "data" / "scripts").mkdir(parents=True)
    (tmp_path / "data" / "scripts" / "a.lua").write_bytes(b"x" * 10)
    (tmp_path / "data" / "b.xml").write_bytes(b"y" * 5)
    (tmp_path / "vazio").mkdir()
    assert measure_tree(tmp_path) == TreeUsage(15, 2, 0)


def test_measure_of_a_missing_tree_is_zero(tmp_path):
    assert measure_tree(tmp_path / "nada") == TreeUsage()


class Entry:
    """``os.DirEntry`` falso: um link responde ``False`` a ``is_dir``/``is_file`` sem seguir."""

    def __init__(self, path: str, kind: str, size: int = 0) -> None:
        self.path, self.kind, self.size = path, kind, size

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        assert follow_symlinks is False
        return self.kind == "dir"

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        assert follow_symlinks is False
        return self.kind in ("file", "gone")  # "gone": some entre a listagem e o stat

    def stat(self, *, follow_symlinks: bool = True):
        assert follow_symlinks is False
        if self.kind == "gone":
            raise FileNotFoundError(2, "sumiu")
        return os.stat_result((0, 0, 0, 0, 0, 0, self.size, 0, 0, 0))


class Listing:
    def __init__(self, entries) -> None:
        self.entries = entries

    def __enter__(self):
        return iter(self.entries)

    def __exit__(self, *exc) -> None:
        return None


def test_measure_does_not_follow_links_and_tolerates_vanishing_files(monkeypatch):
    tree = {"/t": [Entry("/t/a", "file", 1), Entry("/t/link", "link"),
                   Entry("/t/sub", "dir"), Entry("/t/foi", "gone")],
            "/t/sub": [Entry("/t/sub/b", "file", 2), Entry("/t/sub/l2", "link")]}
    monkeypatch.setattr(os, "scandir", lambda path: Listing(tree[str(path).replace("\\", "/")]))
    assert measure_tree("/t") == TreeUsage(3, 2, 1)


def test_unreadable_directories_are_counted_apart(tmp_path, monkeypatch):
    (tmp_path / "ok").mkdir()
    (tmp_path / "ok" / "f").write_bytes(b"abc")
    (tmp_path / "fechado").mkdir()
    real = os.scandir

    def scandir(path):
        if str(path).endswith("fechado"):
            raise PermissionError(13, "Permission denied")
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    assert measure_tree(tmp_path) == TreeUsage(3, 1, 1)


# ---------------------------------------------------------------- config


def test_config_default_and_custom_limit(tmp_path):
    assert load_manager_config(write_v2_config(tmp_path)).workspace_warn_bytes == 2 * 1024 ** 3
    assert load_manager_config(write_v2_config(tmp_path, workspace_warn_bytes=MIB)
                               ).workspace_warn_bytes == MIB


@pytest.mark.parametrize("value", [MIB - 1, 0, True, "2G", 1.5e9])
def test_config_rejects_invalid_limits(tmp_path, value):
    with pytest.raises(ManagerConfigError, match="workspace_warn_bytes"):
        load_manager_config(write_v2_config(tmp_path, workspace_warn_bytes=value))


# ---------------------------------------------------------------- monitor e API


@pytest.fixture
def env(tmp_path, clock, rng):
    e = ApiEnv(tmp_path, clock, rng, config={"workspace_warn_bytes": MIB})
    yield e
    e.close()


def test_monitor_measures_each_binding_and_logs_only_the_large_ones(env):
    token, admin = env.bootstrap_admin()
    sizes = {}

    def measure(path):
        sizes[path] = True
        return TreeUsage(3 * MIB if len(sizes) == 1 else 10, 1, 0)

    monitor = UsageMonitor(env.manager, clock=env.clock, measure=measure)
    env.manager.usage = monitor
    assert env.client.get("/admin/devices", headers=bearer(token)).json()["devices"][0][
        "workspace"] is None
    lines = monitor.run()
    [path] = sizes
    assert path.name == "tree" and path.parent.parent.name == "workspaces"
    assert " workspace_usage device=" in lines[0] and f" bytes={3 * MIB} " in lines[0]
    assert lines[0].endswith(f"limit={MIB}")
    assert " workspace_usage_summary workspaces=1 over_limit=1 " in lines[-1]
    ws = env.client.get("/admin/devices", headers=bearer(token)).json()["devices"][0][
        "workspace"]
    assert ws["bytes"] == 3 * MIB and ws["over_limit"] is True and ws["limit"] == MIB
    assert ws["files"] == 1 and ws["unreadable"] == 0 and ws["measured_at"]
    assert monitor.get(admin).usage.bytes == 3 * MIB


def test_monitor_without_bindings_logs_only_the_summary(env):
    lines = UsageMonitor(env.manager, measure=lambda p: TreeUsage()).run()
    assert len(lines) == 1 and "workspaces=0 over_limit=0 largest_bytes=0" in lines[0]


def test_maintenance_measures_only_every_n_rounds_and_never_at_startup(env):
    calls, logged = [], []

    def usage():
        calls.append(1)
        return ["linha"]

    m = Maintenance(env.ids, usage=usage, usage_every=3, log=logged.append)
    m.run_once()  # a rodada da subida
    for _ in range(5):
        m.tick()
    assert m.rounds == 6 and len(calls) == 2 and logged.count("linha") == 2


def test_measurement_failure_is_logged_and_does_not_stop_the_maintenance(env):
    logged = []

    def broken():
        raise OSError("disco")

    m = Maintenance(env.ids, usage=broken, usage_every=1, log=logged.append)
    m.tick()
    m.tick()
    assert logged.count("medição dos workspaces falhou: OSError") == 2 and m.rounds == 2


# ---------------------------------------------------------------- tsm admin devices list


@pytest.mark.parametrize(("n", "text"), [(0, "0 B"), (512, "512 B"), (2048, "2,0 KiB"),
                                         (5 * MIB, "5,0 MiB"), (int(2.34 * 1024 ** 3),
                                                                 "2,3 GiB")])
def test_size_text(n, text):
    assert _size(n) == text


def test_admin_devices_list_marks_large_workspaces(tmp_path):
    cli = Cli(tmp_path).logged()
    base = {"status": "active", "fingerprint": "SHA256:x", "name": "pc",
            "user": {"display_name": "Ana"}, "ssh_revocation_pending": False}
    cli.t.on("GET", "/admin/devices", 200, {"devices": [
        {**base, "id": "d1", "workspace": {"bytes": int(2.5 * 1024 ** 3), "files": 9,
                                           "unreadable": 0, "limit": 2 * 1024 ** 3,
                                           "over_limit": True, "measured_at": "t"}},
        {**base, "id": "d2", "workspace": {"bytes": 10, "files": 1, "unreadable": 0,
                                           "limit": 2 * 1024 ** 3, "over_limit": False,
                                           "measured_at": "t"}},
        {**base, "id": "d3", "workspace": None}]})
    code, out, _ = cli("admin", "devices", "list")
    assert code == EXIT_OK
    lines = out.splitlines()
    assert lines[0].endswith("Ana / pc [workspace 2,5 GiB > 2,0 GiB]")
    assert lines[1].endswith("Ana / pc") and lines[2].endswith("Ana / pc")
    code, out, _ = cli("admin", "devices", "list", "--json")
    assert json.loads(out)[0]["workspace"]["over_limit"] is True
