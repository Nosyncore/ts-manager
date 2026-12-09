"""``CollabService`` no processo: ordem das operações e segurança dos dados locais.

Manager real do Client (``ManagerClient``) sobre o ``ScriptedTransport``; transporte do
Mutagen e git local falsos; estado local (``StateStore``/``ObjectStore``) real em
``tmp_path``; o cache é montado pelo teste (arquivos e ``.tsm/revision.json``) e lido pelo
``read_cache`` real. O resultado do merge é roteirizado: o merge real é do adaptador git.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.unit.client_fakes import SERVER_ID, TOKEN, HeaderAuth, ScriptedTransport
from tsm_client.adapters.git import MergeOutcome
from tsm_client.adapters.manager import ManagerClient, ManagerTlsRefused, ManagerUnavailable
from tsm_client.collab import CollabService
from tsm_client.login import IdentityPending, IdentityRefused
from tsm_client.config import Config, ConfigError, ManagerSettings, MutagenSettings
from tsm_client.paths import Endpoint
from tsm_client.pulling import DELETE, MARKERS, MERGE, WRITE, CacheNotReady
from tsm_client.service import RefusedError, SessionView
from tsm_client.sessions import Binding, Role
from tsm_client.state import StateError, StateStore
from tsm_common import protocol as P
from tsm_common.manifest import tree_digest
from tsm_common.rules import PROJECT_FILE, ProjectRules

URL = "http://127.0.0.1:8740"
PROJECT = "demo"
BID = "b-1"
PUBLISH = f"/projects/{PROJECT}/bindings/{BID}/publish"
HEAD = f"/projects/{PROJECT}"

SPELLS = "data/scripts/spells.lua"
CREATURES = "data/scripts/creatures.lua"
ITEMS = "data/items.lua"
TOWN = "data/maps/town.lua"

R1 = {
    PROJECT_FILE: json.dumps({"version": 1, "project_id": PROJECT}).encode(),
    SPELLS: b"mana = 20\n",
    CREATURES: b"health = 20\n",
    ITEMS: b"sword = 1\n",
    TOWN: b"town = 1\n",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def commit(n: int) -> str:
    return f"{n:040x}"


# ---------------------------------------------------------------- fakes


def session(*, paused: bool = False, halted: bool = False, value: str = "watching"):
    return SimpleNamespace(paused=paused, status=SimpleNamespace(halted=halted, value=value))


class FakeTransport:
    """O que o ``CollabService`` usa do ``TransportService``."""

    def __init__(self) -> None:
        self.daemon = True
        self.adapter = SimpleNamespace(daemon_running=lambda: self.daemon)
        self.sessions: dict[Role, object | None] = {Role.UPLOAD: session(),
                                                    Role.DOWNLOAD: session()}
        self.calls: list[str] = []
        self.on_flush = None

    def status(self) -> list[SessionView]:
        return [SessionView(BID, role, f"tsm-{BID}-{role.value}", s)
                for role, s in self.sessions.items()]

    def flush(self, role: Role) -> None:
        self.calls.append(f"flush {role.value}")
        if self.on_flush is not None:
            self.on_flush(role)

    def up(self):
        self.calls.append("up")
        return [SimpleNamespace(spec=SimpleNamespace(name=f"tsm-{BID}-download"),
                                action="created")]


class FakeGit:
    def __init__(self) -> None:
        self.merges: list[tuple[bytes, bytes, bytes]] = []
        self.outcome: MergeOutcome | None = None
        self.on_merge = None
        self.diffs: list[tuple[Path | None, Path | None, str]] = []

    def merge(self, ours: bytes, base: bytes, theirs: bytes) -> MergeOutcome:
        self.merges.append((ours, base, theirs))
        if self.on_merge is not None:
            self.on_merge()
        assert self.outcome is not None, "merge não roteirizado"
        return self.outcome

    def diff(self, old: Path | None, new: Path | None, label: str) -> str:
        self.diffs.append((old, new, label))
        return f"diff {label}\n"


class Env:
    def __init__(self, tmp_path: Path, faults: dict | None = None) -> None:
        self.tmp = tmp_path
        self.local = tmp_path / "work"
        self.cache = tmp_path / "cache"
        self.store = StateStore(tmp_path / "state")
        self.http = ScriptedTransport()
        self.manager = ManagerClient(URL, HeaderAuth(TOKEN), transport=self.http)
        self.transport = FakeTransport()
        self.git = FakeGit()
        self.binding = Binding(BID, PROJECT, local=Endpoint(None, str(self.local)),
                               cache=Endpoint(None, str(self.cache)),
                               workspace=Endpoint(None, str(tmp_path / "ws")),
                               shared=Endpoint(None, str(tmp_path / "shared")),
                               rules=ProjectRules())
        self.cfg = config(tmp_path, (self.binding,))
        self.faults = faults if faults is not None else {}
        self.svc = CollabService(self.cfg, self.transport, self.manager, self.git,
                                 self.store, faults=self.faults)

    # ------------------------------------------------------------ cache e estado

    def put_cache(self, revision: int, files: dict[str, bytes], *,
                  project: str = PROJECT) -> P.RevisionInfo:
        if self.cache.exists():
            shutil.rmtree(self.cache)
        self.cache.mkdir(parents=True)
        for rel, data in files.items():
            p = self.cache / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        info = P.RevisionInfo(project, revision, commit(revision),
                              {rel: sha(data) for rel, data in files.items()})
        (self.cache / P.RESERVED_DIR).mkdir()
        (self.cache / P.REVISION_FILE).write_text(info.to_json(), encoding="utf-8")
        return info

    def initialized(self) -> Env:
        self.put_cache(1, R1)
        self.svc.init(wait=0)
        self.transport.calls.clear()
        return self

    def state(self):
        return self.store.load(BID)

    def read(self, rel: str) -> bytes:
        return (self.local / rel).read_bytes()

    def write(self, rel: str, data: bytes) -> None:
        p = self.local / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    # ------------------------------------------------------------ respostas do Manager

    def published(self, revision: int, changes: dict[str, bytes | None]) -> None:
        files = dict(self.store.manifest(self.state().base_commit))
        for rel, data in changes.items():
            if data is None:
                files.pop(rel, None)
            else:
                files[rel] = sha(data)
        self.http.on("POST", PUBLISH, 200, {"status": P.PUBLISHED, "commit": commit(revision),
                                            "revision": revision,
                                            "tree_digest": tree_digest(files)})

    def head(self, revision: int) -> None:
        self.http.on("GET", HEAD, 200, {"project_id": PROJECT,
                                        "head": {"revision": revision,
                                                 "commit": commit(revision)}})

    def publish_bodies(self) -> list[dict]:
        return [r["body"] for r in self.http.requests if r["path"] == PUBLISH]


def config(tmp_path: Path, bindings: tuple[Binding, ...], *, manager: bool = True) -> Config:
    return Config(path=tmp_path / "config.json", device_id="d-1",
                  mutagen=MutagenSettings(tmp_path / "mutagen", None, None, None),
                  bindings=bindings, state_directory=tmp_path / "state",
                  manager=ManagerSettings(URL, SERVER_ID) if manager else None)


@pytest.fixture
def env(tmp_path) -> Env:
    return Env(tmp_path)


@pytest.fixture
def ready(tmp_path) -> Env:
    return Env(tmp_path).initialized()


# ================================================================ construção e vínculo


def test_requires_collaboration_config(tmp_path):
    e = Env(tmp_path)
    with pytest.raises(ConfigError, match="tsm enroll"):
        CollabService(config(tmp_path, (e.binding,), manager=False), e.transport, e.manager,
                      e.git, e.store)


def test_binding_selection(env):
    assert env.svc.binding(BID) is env.binding
    with pytest.raises(ConfigError, match="desconhecido"):
        env.svc.binding("outro")
    other = Binding("b-2", "outro", local=Endpoint(None, str(env.tmp / "w2")),
                    cache=Endpoint(None, str(env.tmp / "c2")),
                    workspace=Endpoint(None, str(env.tmp / "ws2")),
                    shared=Endpoint(None, str(env.tmp / "sh2")), rules=ProjectRules())
    svc = CollabService(config(env.tmp, (env.binding, other)), env.transport, env.manager,
                        env.git, env.store)
    with pytest.raises(ConfigError, match="--binding"):
        svc.binding()
    assert svc.binding("b-2") is other


def test_commands_refuse_uninitialized_binding(env):
    with pytest.raises(RefusedError, match="tsm init"):
        env.svc.changes()
    with pytest.raises(RefusedError, match="tsm init"):
        env.svc.publish(None)
    with pytest.raises(RefusedError, match="tsm init"):
        env.svc.pull(wait=0)


# ================================================================ init


def test_init_writes_files_and_base(env):
    env.put_cache(1, R1)
    out = env.svc.init(wait=0)
    assert out["revision"] == 1 and out["commit"] == commit(1) and out["files"] == len(R1)
    for rel, data in R1.items():
        assert env.read(rel) == data
    st = env.state()
    assert (st.base_commit, st.base_revision, st.pending_publish) == (commit(1), 1, None)
    assert env.store.manifest(commit(1)) == {rel: sha(d) for rel, d in R1.items()}
    # o download sobe antes da espera; o upload só depois da base gravada
    assert env.transport.calls[0] == "up" and env.transport.calls[-1] == "up"
    assert "flush download" in env.transport.calls


def test_init_refuses_non_empty_folder(env):
    env.write("x.txt", b"meu")
    env.put_cache(1, R1)
    with pytest.raises(RefusedError, match="vazia"):
        env.svc.init(wait=0)
    assert env.state() is None and env.transport.calls == []


def test_init_refuses_file_in_place_of_folder(env):
    env.local.write_bytes(b"arquivo")
    with pytest.raises(RefusedError, match="vazia"):
        env.svc.init(wait=0)


def test_init_refuses_second_init(ready):
    with pytest.raises(RefusedError, match="já inicializado"):
        ready.svc.init(wait=0)


def test_init_waits_for_the_cache(env, monkeypatch):
    monkeypatch.setattr("tsm_client.pulling.time.sleep", lambda s: None)
    flushes = []

    def arrive(role):
        flushes.append(role)
        if len(flushes) == 2:  # o revision.json chega depois da segunda espera
            env.put_cache(1, R1)
        if len(flushes) == 1:
            raise RuntimeError("flush falhou")  # falha do flush não interrompe a espera

    env.transport.on_flush = arrive
    out = env.svc.init(wait=30)
    assert out["revision"] == 1 and len(flushes) == 2
    assert env.read(SPELLS) == R1[SPELLS]


def test_init_times_out_without_writing(env):
    with pytest.raises(CacheNotReady, match=r"revision\.json"):
        env.svc.init(wait=0)
    assert not env.local.exists() and env.state() is None


def test_init_refuses_cache_of_another_project(env):
    env.put_cache(1, R1, project="outro")
    with pytest.raises(RefusedError, match="projeto outro"):
        env.svc.init(wait=0)
    assert env.state() is None


# ================================================================ changes e diff


def test_changes_and_diff(ready):
    ready.write(SPELLS, b"mana = 99\n")
    (ready.local / ITEMS).unlink()
    ready.write("data/new.lua", b"novo\n")
    kinds = {c.path: c.kind for c in ready.svc.changes()}
    assert kinds == {SPELLS: "modified", ITEMS: "deleted", "data/new.lua": "added"}
    out = ready.svc.diff(None)
    assert out.count("diff ") == 3
    by_label = {label: (old, new) for old, new, label in ready.git.diffs}
    assert by_label[ITEMS][1] is None  # excluído: sem o lado local
    assert by_label["data/new.lua"][0] is None  # novo: sem a base
    assert by_label[SPELLS][0] == ready.store.objects.path(sha(R1[SPELLS]))
    with pytest.raises(RefusedError, match="sem mudança local"):
        ready.svc.diff([TOWN])


# ================================================================ publish


def test_publish_refuses_without_changes(ready):
    with pytest.raises(RefusedError, match="nada a publicar"):
        ready.svc.publish(None)
    ready.write(SPELLS, b"mana = 99\n")
    with pytest.raises(RefusedError, match=f"sem mudança local: {TOWN}"):
        ready.svc.publish([TOWN])


def test_publish_dry_run_sends_nothing(ready):
    ready.write(SPELLS, b"mana = 99\n")
    ready.transport.daemon = False  # o dry-run não exige sessão
    rep = ready.svc.publish(None, dry_run=True)
    assert rep.status == "dry_run" and rep.dry_run
    assert rep.changes == [{"path": SPELLS, "op": P.OP_PUT, "sha256": sha(b"mana = 99\n"),
                            "size": 10}]
    assert ready.state().pending_publish is None and ready.http.requests == []
    assert ready.store.objects.has(sha(b"mana = 99\n"))  # snapshot guardado


def test_publish_mass_deletion_needs_confirmation(ready):
    for rel in (SPELLS, CREATURES, ITEMS):
        (ready.local / rel).unlink()
    with pytest.raises(RefusedError, match="--confirm-deletions"):
        ready.svc.publish(None)
    assert ready.http.requests == []
    ready.published(2, {SPELLS: None, CREATURES: None, ITEMS: None})
    rep = ready.svc.publish(None, confirm_deletions=True)
    assert rep.status == P.PUBLISHED
    assert {c["op"] for c in ready.publish_bodies()[0]["changes"]} == {P.OP_DELETE}


def test_publish_refuses_bad_paths(ready):
    nfd = unicodedata.normalize("NFD", "data/é.lua")
    ready.write(nfd, b"x\n")
    with pytest.raises(RefusedError, match="caminhos recusados"):
        ready.svc.publish(None)
    assert ready.state().pending_publish is None and ready.http.requests == []


@pytest.mark.parametrize("setup, match", [
    (lambda t: setattr(t, "daemon", False), "daemon do Mutagen parado"),
    (lambda t: t.sessions.__setitem__(Role.UPLOAD, None), "upload ausente"),
    (lambda t: t.sessions.__setitem__(Role.UPLOAD, session(paused=True)), "upload pausada"),
    (lambda t: t.sessions.__setitem__(Role.UPLOAD, session(halted=True,
                                                            value="halted-on-root-deletion")),
     "halted-on-root-deletion"),
])
def test_publish_requires_a_healthy_upload_session(ready, setup, match):
    ready.write(SPELLS, b"mana = 99\n")
    setup(ready.transport)
    with pytest.raises(RefusedError, match=match):
        ready.svc.publish(None)
    assert ready.state().pending_publish is None and ready.http.requests == []


def test_publish_published_advances_base_at_the_end(ready):
    ready.write(SPELLS, b"mana = 99\n")
    (ready.local / ITEMS).unlink()
    ready.published(2, {SPELLS: b"mana = 99\n", ITEMS: None})
    rep = ready.svc.publish(None, message="mana")
    assert rep.status == P.PUBLISHED
    body = ready.publish_bodies()[0]
    assert body["base"] == {"commit": commit(1)} and body["message"] == "mana"
    assert ready.transport.calls == ["flush upload"]  # flush antes de enviar
    st = ready.state()
    assert (st.base_commit, st.base_revision, st.pending_publish) == (commit(2), 2, None)
    manifest = ready.store.manifest(commit(2))
    assert manifest[SPELLS] == sha(b"mana = 99\n") and ITEMS not in manifest
    assert ready.svc.changes() == []


def test_publish_with_diverging_tree_keeps_base(ready):
    ready.write(SPELLS, b"mana = 99\n")
    ready.http.on("POST", PUBLISH, 200, {"status": P.PUBLISHED, "commit": commit(2),
                                         "revision": 2, "tree_digest": "0" * 64})
    with pytest.raises(StateError, match="diverge"):
        ready.svc.publish(None)
    st = ready.state()
    assert st.base_commit == commit(1) and st.pending_publish is not None


@pytest.mark.parametrize("http, status", [
    (200, P.NO_CHANGE), (409, P.CONFLICT), (409, P.RULES_MISMATCH), (409, P.STALE_BASE),
    (409, P.WORKSPACE_UNREADABLE)])
def test_publish_final_refusals_clear_pending_without_moving_base(ready, http, status):
    ready.write(SPELLS, b"mana = 99\n")
    ready.http.on("POST", PUBLISH, http, {"status": status, "message": status})
    rep = ready.svc.publish(None)
    assert rep.status == status
    st = ready.state()
    assert st.pending_publish is None and st.base_commit == commit(1)


@pytest.mark.parametrize("http, status", [(503, P.BUSY), (500, "error")])
def test_publish_busy_or_server_error_keeps_pending(ready, http, status):
    ready.write(SPELLS, b"mana = 99\n")
    ready.http.on("POST", PUBLISH, http, {"status": status})
    rep = ready.svc.publish(None)
    assert rep.status == status
    assert ready.state().pending_publish is not None
    with pytest.raises(RefusedError, match="--resume"):
        ready.svc.publish(None)
    with pytest.raises(RefusedError, match="--resume"):
        ready.svc.pull(wait=0)


def test_resume_without_pending_is_refused(ready):
    with pytest.raises(RefusedError, match="não há publicação pendente"):
        ready.svc.publish(None, resume=True)


def test_publish_manager_unavailable_keeps_pending_and_resume_uses_same_key(ready):
    ready.write(SPELLS, b"mana = 99\n")
    ready.http.fail = ConnectionRefusedError("recusado")
    with pytest.raises(ManagerUnavailable):
        ready.svc.publish(None)
    pending = ready.state().pending_publish
    assert pending is not None
    ready.http.fail = None
    ready.write(SPELLS, b"mana = 77\n")  # edição depois do snapshot não entra
    ready.published(2, {SPELLS: b"mana = 99\n"})
    rep = ready.svc.publish(None, resume=True)
    assert rep.status == P.PUBLISHED
    assert ready.publish_bodies() == [pending["body"]]
    assert ready.state().pending_publish is None
    assert ready.store.manifest(commit(2))[SPELLS] == sha(b"mana = 99\n")


@pytest.mark.parametrize("point, sent", [("before_send", 0), ("after_send", 1)])
def test_publish_crash_then_resume_concludes(tmp_path, point, sent):
    e = Env(tmp_path, faults={"crash": point}).initialized()
    e.write(SPELLS, b"mana = 99\n")
    e.published(2, {SPELLS: b"mana = 99\n"})
    with pytest.raises(KeyboardInterrupt):
        e.svc.publish(None)
    st = e.state()
    assert st.pending_publish is not None and st.base_commit == commit(1)
    assert len(e.publish_bodies()) == sent
    e.faults.clear()
    rep = e.svc.publish(None, resume=True)
    assert rep.status == P.PUBLISHED
    keys = {b["idempotency_key"] for b in e.publish_bodies()}
    assert keys == {st.pending_publish["body"]["idempotency_key"]}
    assert e.state().base_commit == commit(2) and e.state().pending_publish is None


def test_resume_requires_session(ready):
    ready.write(SPELLS, b"mana = 99\n")
    ready.http.on("POST", PUBLISH, 503, {"status": P.BUSY})
    ready.svc.publish(None)
    ready.transport.sessions[Role.UPLOAD] = None
    with pytest.raises(RefusedError, match="upload ausente"):
        ready.svc.publish(None, resume=True)
    assert ready.state().pending_publish is not None


# ================================================================ pull


def test_pull_up_to_date(ready):
    ready.head(1)
    rep = ready.svc.pull(wait=0)
    assert rep.status == "up_to_date" and rep.revision == 1 and rep.warning is None
    assert ready.store.pulls(BID) == []


def test_pull_writes_and_deletes_keeping_local_content(ready):
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    del files[ITEMS]
    files["data/new.lua"] = b"novo\n"
    ready.put_cache(2, files)
    ready.head(2)
    rep = ready.svc.pull(wait=0)
    assert rep.status == "updated" and rep.revision == 2
    assert ready.read(SPELLS) == b"mana = 30\n" and ready.read("data/new.lua") == b"novo\n"
    assert not (ready.local / ITEMS).exists()
    record = json.loads(Path(rep.record).read_text(encoding="utf-8"))
    ops = {op["path"]: op for op in record["ops"]}
    assert {p: op["action"] for p, op in ops.items()} == {
        SPELLS: WRITE, ITEMS: DELETE, "data/new.lua": WRITE}
    # o conteúdo local sobrescrito ou apagado foi guardado antes
    assert ops[SPELLS]["preimage"] == sha(R1[SPELLS])
    assert ops[ITEMS]["preimage"] == sha(R1[ITEMS])
    assert ops["data/new.lua"]["preimage"] is None
    assert ready.store.objects.read(sha(R1[ITEMS])) == R1[ITEMS]
    st = ready.state()
    assert (st.base_commit, st.base_revision) == (commit(2), 2)


def test_pull_deletes_empty_parent_directories(ready):
    files = dict(R1)
    del files[TOWN]
    ready.put_cache(2, files)
    ready.head(2)
    assert ready.svc.pull(wait=0).status == "updated"
    assert not (ready.local / "data" / "maps").exists()
    assert (ready.local / "data").is_dir()


def test_pull_merges_both_sides(ready):
    ready.write(SPELLS, b"mana = 20\nluz = 1\n")
    ready.put_cache(2, R1 | {SPELLS: b"mana = 30\n"})
    ready.head(2)
    ready.git.outcome = MergeOutcome(0, b"mana = 30\nluz = 1\n")
    rep = ready.svc.pull(wait=0)
    assert rep.status == "updated"
    assert ready.git.merges == [(b"mana = 20\nluz = 1\n", R1[SPELLS], b"mana = 30\n")]
    assert ready.read(SPELLS) == b"mana = 30\nluz = 1\n"
    assert ready.store.objects.has(sha(b"mana = 30\nluz = 1\n"))
    assert [op.action for op in rep.plan.changes] == [MERGE]
    # a mudança local continua como mudança em relação à nova base
    assert [c.path for c in ready.svc.changes()] == [SPELLS]


def test_pull_conflict_blocks_without_writing(ready):
    ready.write(SPELLS, b"mana = 21\n")
    ready.write(CREATURES, b"health = 20\n")
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    files[ITEMS] = b"sword = 2\n"
    ready.put_cache(2, files)
    ready.head(2)
    ready.git.outcome = MergeOutcome(1, b"<<<<<<< local\n...\n>>>>>>> revisao\n")
    rep = ready.svc.pull(wait=0)
    assert rep.status == "blocked" and [c.path for c in rep.plan.conflicts] == [SPELLS]
    assert ready.read(SPELLS) == b"mana = 21\n" and ready.read(ITEMS) == R1[ITEMS]
    assert ready.state().base_commit == commit(1) and ready.store.pulls(BID) == []


def test_pull_markers_then_publish_refuses_until_resolved(ready):
    conflict = b"<<<<<<< local\nmana = 21\n=======\nmana = 30\n>>>>>>> revisao\n"
    ready.write(SPELLS, b"mana = 21\n")
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    ready.put_cache(2, files)
    ready.head(2)
    ready.git.outcome = MergeOutcome(1, conflict)
    rep = ready.svc.pull(wait=0, resolutions={SPELLS: "markers"})
    assert rep.status == "updated" and [op.action for op in rep.plan.changes] == [MARKERS]
    assert ready.read(SPELLS) == conflict and ready.state().markers == [SPELLS]
    with pytest.raises(RefusedError, match="marcadores"):
        ready.svc.publish(None)
    ready.write(SPELLS, b"mana = 25\n")
    ready.published(3, {SPELLS: b"mana = 25\n"})
    assert ready.svc.publish(None).status == P.PUBLISHED
    assert ready.state().markers == []


def test_pull_mass_deletion_needs_confirmation(ready):
    files = {k: v for k, v in R1.items() if k in (PROJECT_FILE, TOWN)}
    ready.put_cache(2, files)
    ready.head(2)
    with pytest.raises(RefusedError, match="--confirm-deletions"):
        ready.svc.pull(wait=0)
    assert ready.read(SPELLS) == R1[SPELLS]
    assert ready.svc.pull(wait=0, confirm_deletions=True).status == "updated"
    assert not (ready.local / SPELLS).exists()


def test_pull_dry_run_writes_nothing(ready):
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    ready.put_cache(2, files)
    ready.head(2)
    rep = ready.svc.pull(wait=0, dry_run=True)
    assert rep.status == "dry_run" and [op.path for op in rep.plan.changes] == [SPELLS]
    assert ready.read(SPELLS) == R1[SPELLS] and ready.state().base_commit == commit(1)


def test_pull_skips_file_edited_during_the_pull(ready):
    """Edição entre o plano e a escrita: o arquivo não é sobrescrito e a base não avança."""
    ready.write(SPELLS, b"mana = 21\n")
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    files[ITEMS] = b"sword = 2\n"
    ready.put_cache(2, files)
    ready.head(2)
    ready.git.outcome = MergeOutcome(0, b"mana = 31\n")
    # o merge acontece no plano; a edição de ITEMS chega logo depois
    ready.git.on_merge = lambda: ready.write(ITEMS, b"sword = 9\n")
    rep = ready.svc.pull(wait=0)
    assert rep.status == "incomplete" and rep.skipped == [ITEMS]
    assert ready.read(ITEMS) == b"sword = 9\n" and ready.read(SPELLS) == b"mana = 31\n"
    assert ready.state().base_commit == commit(1)
    record = json.loads(Path(rep.record).read_text(encoding="utf-8"))
    assert record["skipped"] == [ITEMS]


def test_pull_rechecks_hash_of_the_saved_copy(ready, monkeypatch):
    """Edição entre a conferência do hash e a cópia guardada: o arquivo fica como está."""
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    ready.put_cache(2, files)
    ready.head(2)
    objects = ready.store.objects
    original = objects.put_file

    def racing_put(src):
        if Path(src) == ready.local / SPELLS:
            Path(src).write_bytes(b"mana = 22\n")
        return original(src)

    monkeypatch.setattr(objects, "put_file", racing_put)
    rep = ready.svc.pull(wait=0)
    assert rep.status == "incomplete" and rep.skipped == [SPELLS]
    assert ready.read(SPELLS) == b"mana = 22\n"
    assert ready.state().base_commit == commit(1)


def test_pull_crash_mid_way_then_repeat_concludes(tmp_path):
    e = Env(tmp_path, faults={"crash": "mid_pull"}).initialized()
    files = dict(R1)
    files[CREATURES] = b"health = 30\n"
    files[SPELLS] = b"mana = 30\n"
    e.put_cache(2, files)
    e.head(2)
    with pytest.raises(KeyboardInterrupt):
        e.svc.pull(wait=0)
    written = [rel for rel in (CREATURES, SPELLS) if e.read(rel) == files[rel]]
    assert len(written) == 1  # a primeira operação foi aplicada, a segunda não
    assert e.state().base_commit == commit(1)
    e.faults.clear()
    rep = e.svc.pull(wait=0)
    assert rep.status == "updated"
    assert e.read(CREATURES) == b"health = 30\n" and e.read(SPELLS) == b"mana = 30\n"
    assert e.state().base_commit == commit(2)
    assert e.svc.changes() == []


def test_pull_refuses_cache_behind_the_base(ready):
    ready.write(SPELLS, b"mana = 99\n")
    ready.published(2, {SPELLS: b"mana = 99\n"})
    ready.svc.publish(None)  # base em r2; o cache continua em r1
    ready.http.fail = ConnectionRefusedError("recusado")
    with pytest.raises(CacheNotReady, match="aguardando revisão mais nova"):
        ready.svc.pull(wait=0)


def test_pull_with_manager_unavailable_uses_verified_cache(ready):
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    ready.put_cache(2, files)
    ready.http.fail = ConnectionRefusedError("recusado")
    rep = ready.svc.pull(wait=0)
    assert rep.status == "updated" and "Manager inacessível" in rep.warning


def test_pull_warns_when_cache_is_behind_the_head(ready):
    files = dict(R1)
    files[SPELLS] = b"mana = 30\n"
    ready.put_cache(2, files)
    ready.head(3)
    rep = ready.svc.pull(wait=0)
    assert rep.status == "updated" and rep.revision == 2
    assert "r2" in rep.warning and "r3" in rep.warning


def test_pull_requires_download_session(ready):
    ready.transport.sessions[Role.DOWNLOAD] = session(paused=True)
    with pytest.raises(RefusedError, match="download pausada"):
        ready.svc.pull(wait=0)


# ================================================================ consultas no Manager


def test_history_show_audit_and_rollback(ready):
    ready.http.on("GET", f"/projects/{PROJECT}/revisions", 200, {"revisions": [{"number": 1}]})
    ready.http.on("GET", f"/projects/{PROJECT}/revisions/1", 200, {"number": 1, "files": []})
    ready.http.on("GET", f"/projects/{PROJECT}/audit", 200, {"events": [{"action": "x"}]})
    ready.http.on("POST", f"/projects/{PROJECT}/rollback", 200, {"status": P.PUBLISHED})
    assert ready.svc.history(limit=5) == [{"number": 1}]
    assert ready.svc.show(1) == {"number": 1, "files": []}
    assert ready.svc.audit(limit=7) == [{"action": "x"}]
    resp = ready.svc.rollback(1, "volta")
    assert resp.status == P.PUBLISHED
    queries = {r["path"]: r["query"] for r in ready.http.requests}
    assert queries[f"/projects/{PROJECT}/revisions"] == "limit=5"
    assert queries[f"/projects/{PROJECT}/audit"] == "limit=7"
    body = ready.http.requests[-1]["body"]
    assert body["target"] == 1 and body["message"] == "volta" and body["idempotency_key"]


@pytest.mark.parametrize("call, path", [
    (lambda s: s.history(), f"/projects/{PROJECT}/revisions"),
    (lambda s: s.show(2), f"/projects/{PROJECT}/revisions/2"),
    (lambda s: s.audit(), f"/projects/{PROJECT}/audit"),
])
def test_queries_refused_show_status_and_http(ready, call, path):
    ready.http.on("GET", path, 403, {"status": P.FORBIDDEN, "message": "exige admin"})
    with pytest.raises(RefusedError) as exc:
        call(ready.svc)
    assert str(exc.value) == "Manager: exige admin (forbidden, HTTP 403)"


def test_queries_refused_without_status_show_only_http(ready):
    ready.http.on("GET", f"/projects/{PROJECT}/audit", 403, {"message": "proibido"})
    with pytest.raises(RefusedError) as exc:
        ready.svc.audit()
    assert str(exc.value) == "Manager: proibido (HTTP 403)"
    ready.http.routes.clear()
    ready.http.on("GET", f"/projects/{PROJECT}/audit", 502, {})
    with pytest.raises(RefusedError) as exc:
        ready.svc.audit()
    assert str(exc.value) == "Manager: error (HTTP 502)"


def test_status_info(env):
    assert env.svc.status_info() == {"binding": BID, "initialized": False}
    env.initialized()
    env.write(SPELLS, b"mana = 99\n")
    env.head(1)
    info = env.svc.status_info()
    assert info["initialized"] and info["base_revision"] == 1 and info["local_changes"] == 1
    assert info["head"] == {"revision": 1, "commit": commit(1)}
    assert info["pending_publish"] is False and info["markers"] == []


@pytest.mark.parametrize(("exc", "kind", "pending"), [
    (IdentityRefused("dispositivo revogado"), "identity", False),
    (IdentityPending("aguardando aprovação"), "identity", True),
    (ManagerTlsRefused("certificado recusado"), "tls", False),
])
def test_status_info_keeps_the_local_state_when_the_manager_refuses(env, exc, kind, pending):
    env.initialized()
    env.write(SPELLS, b"mana = 99\n")

    def refuse(*_a, **_k):
        raise exc

    env.svc.manager.project = refuse
    info = env.svc.status_info()
    assert info["base_revision"] == 1 and info["local_changes"] == 1 and info["head"] is None
    assert info["manager_error"] == {"kind": kind, "pending": pending, "message": str(exc)}


def test_status_info_without_manager(ready):
    ready.http.fail = ConnectionRefusedError("recusado")
    assert ready.svc.status_info()["head"] is None
    ready.http.fail = None
    ready.http.on("GET", HEAD, 403, {"status": P.FORBIDDEN})
    assert ready.svc.status_info()["head"] is None


# ---------------------------------------------------------------- depois de uma restauração


def emptied_upload(ready) -> list:
    resets: list = []
    ready.transport.adapter.reset = lambda ids: resets.append(list(ids))
    ready.transport.sessions[Role.UPLOAD] = SimpleNamespace(
        paused=False, identifier="sync_U1", name=f"tsm-{BID}-upload",
        status=SimpleNamespace(halted=True, value="halted-on-root-emptied"))
    return resets


def test_publish_resets_the_upload_emptied_on_the_server(ready):
    resets = emptied_upload(ready)
    ready.write(SPELLS, b"mana = 99\n")
    ready.published(2, {SPELLS: b"mana = 99\n"})
    rep = ready.svc.publish(None)
    assert rep.status == P.PUBLISHED
    assert resets == [["sync_U1"], ["sync_U1"]]  # no snapshot e antes do flush
    assert ready.transport.calls == ["flush upload"]
    assert ready.svc.notices and "workspace no servidor estava vazio" in ready.svc.notices[0]


def test_emptied_upload_with_an_empty_local_folder_is_refused(ready):
    resets = emptied_upload(ready)
    shutil.rmtree(ready.local)
    ready.local.mkdir()
    with pytest.raises(RefusedError, match="halted-on-root-emptied"):
        ready.svc._require_session(ready.binding, Role.UPLOAD)
    assert resets == [] and ready.svc.notices == []


def test_emptied_download_is_never_reset(ready):
    resets: list = []
    ready.transport.adapter.reset = lambda ids: resets.append(list(ids))
    ready.transport.sessions[Role.DOWNLOAD] = session(halted=True,
                                                      value="halted-on-root-emptied")
    with pytest.raises(RefusedError, match="download parada por salvaguarda"):
        ready.svc.pull(wait=0)
    assert resets == []


def manager_went_back(ready) -> None:
    """Base local em r2; o Manager restaurado de um backup de r1."""
    ready.write(SPELLS, b"mana = 99\n")
    ready.published(2, {SPELLS: b"mana = 99\n"})
    assert ready.svc.publish(None).status == P.PUBLISHED
    ready.put_cache(1, R1)
    ready.head(1)


def test_pull_with_the_manager_behind_the_base_is_refused(ready):
    manager_went_back(ready)
    with pytest.raises(RefusedError, match="--accept-older") as exc:
        ready.svc.pull(wait=0)
    assert "o Manager está em r1 e a base local em r2" in str(exc.value)
    assert ready.state().base_revision == 2 and ready.read(SPELLS) == b"mana = 99\n"


def test_pull_accept_older_moves_the_base_and_keeps_the_folder(ready):
    manager_went_back(ready)
    rep = ready.svc.pull(wait=0, dry_run=True, accept_older=True)
    assert rep.status == "dry_run" and rep.local_changes == 1
    assert ready.state().base_revision == 2
    rep = ready.svc.pull(wait=0, accept_older=True)
    assert rep.status == "older" and rep.revision == 1 and rep.local_changes == 1
    st = ready.state()
    assert (st.base_commit, st.base_revision) == (commit(1), 1)
    assert ready.read(SPELLS) == b"mana = 99\n"
    assert [c.path for c in ready.svc.changes()] == [SPELLS]
    record = json.loads(Path(rep.record).read_text(encoding="utf-8"))
    assert record["accept_older"] is True and record["to"] == commit(1)


def test_accept_older_waits_for_the_cache_of_the_manager_head(ready):
    manager_went_back(ready)
    ready.put_cache(1, {**R1, SPELLS: b"mana = 7\n"})  # r1 de antes, outro commit no cache
    info = P.RevisionInfo(PROJECT, 1, "f" * 40, {})
    (ready.cache / P.REVISION_FILE).write_text(info.to_json(), encoding="utf-8")
    with pytest.raises(CacheNotReady):
        ready.svc.pull(wait=0, accept_older=True)
    assert ready.state().base_revision == 2


def test_accept_older_only_when_the_manager_is_behind(ready):
    ready.head(1)
    with pytest.raises(RefusedError, match="só vale com o Manager atrás"):
        ready.svc.pull(wait=0, accept_older=True)
