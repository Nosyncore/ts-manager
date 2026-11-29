"""Linhas de log do Manager: formato, ``request`` por requisição e ``event`` depois do commit."""

from __future__ import annotations

import asyncio
import io
import json
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from tests.unit.api_env import ApiEnv, bearer
from tsm_manager import logs
from tsm_manager.api import create_app
from tsm_manager.db import Database
from tsm_manager.identity import invites
from tsm_manager.identity.base import Actor

NOW = datetime(2026, 11, 29, 12, 0, 5, 123456, tzinfo=UTC)


def fixed() -> datetime:
    return NOW


# ---------------------------------------------------------------- formato


@pytest.mark.parametrize(("raw", "expected"), [
    ("tsm-d-0123abcd4567", "tsm-d-0123abcd4567"),
    ("/admin/requests/9f1c/approve", "/admin/requests/9f1c/approve"),
    ("127.0.0.1", "127.0.0.1"),
    (200, "200"),
    (None, "-"),
    (True, "True"),
    ("", '""'),
    ("dois termos", '"dois termos"'),
    ("a\nb", '"a\\nb"'),
    ('x" forjado=1', '"x\\" forjado=1"'),
    ("tab\tnul\x00", '"tab\\tnul\\u0000"'),
    ("del\x7fc1\x85ls ", '"del\\u007fc1\\u0085ls\\u2028"'),
    ("ação", '"ação"'),
    ({"b": 1, "a": [1, "x y"]}, '"{\\"a\\":[1,\\"x y\\"],\\"b\\":1}"'),
])
def test_value_is_raw_only_when_safe(raw, expected):
    assert logs.value(raw) == expected


def test_long_values_are_cut_and_quoted():
    out = logs.value("a" * 500)
    assert out == '"' + "a" * (logs.MAX_VALUE - 1) + '…"'
    assert "\n" not in logs.value("x\n" * 300)


def test_line_has_utc_time_kind_and_pairs():
    line = logs.line("request", [("ip", "10.0.0.1"), ("path", "/a b")], now=fixed)
    assert line == '2026-11-29T12:00:05Z request ip=10.0.0.1 path="/a b"'


def test_request_line_rounds_milliseconds():
    line = logs.request_line("10.0.0.1", "POST", "/auth/verify", 401, 12.6, now=fixed)
    assert line == ("2026-11-29T12:00:05Z request ip=10.0.0.1 method=POST path=/auth/verify "
                    "status=401 ms=13")


def test_event_line_redacts_secret_fields():
    line = logs.event_line({"event": "login", "project": None, "user": "u1", "device": "d1",
                            "fields": {"scope": "full", "token": "tsm-s-SEGREDO",
                                       "code": "tsm-inv-SEGREDO", "public_key": "ssh-ed25519 A",
                                       "signature": "-----BEGIN SSH SIGNATURE-----",
                                       "private_key": "x", "session": "s1"}}, now=fixed)
    assert line.startswith("2026-11-29T12:00:05Z event name=login project=- user=u1 device=d1 ")
    assert "SEGREDO" not in line and "ssh-ed25519" not in line and "BEGIN" not in line
    fields = json.loads(json.loads(line.split(" fields=", 1)[1]))
    assert fields == {"code": "<omitido>", "private_key": "<omitido>",
                      "public_key": "<omitido>", "scope": "full", "session": "s1",
                      "signature": "<omitido>", "token": "<omitido>"}


def test_writer_writes_whole_lines_and_flushes():
    out = io.StringIO()
    w = logs.LogWriter(out)
    w("um")
    w.event({"event": "init", "project": "demo", "user": None, "device": None, "fields": {}})
    lines = out.getvalue().splitlines()
    assert lines[0] == "um" and " event name=init project=demo " in lines[1]


# ---------------------------------------------------------------- middleware


def run_asgi(app, path="/x", *, query=b"", client=("10.1.2.3", 5555)):
    scope = {"type": "http", "method": "GET", "path": path, "query_string": query,
             "headers": [(b"authorization", b"Bearer tsm-s-SEGREDO")], "client": client}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


class Ticks:
    def __init__(self, *values: float) -> None:
        self.values = list(values)

    def __call__(self) -> float:
        return self.values.pop(0)


def test_middleware_logs_status_path_ip_and_time_without_query_or_headers():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    written = []
    mw = logs.RequestLog(app, written.append, clock=Ticks(1.0, 1.25), now=fixed)
    run_asgi(mw, "/a\nb", query=b"token=tsm-s-SEGREDO")
    assert written == ['2026-11-29T12:00:05Z request ip=10.1.2.3 method=GET path="/a\\nb" '
                       'status=404 ms=250']


def test_middleware_logs_500_when_the_app_raises():
    async def app(scope, receive, send):
        raise RuntimeError("falha")

    written = []
    mw = logs.RequestLog(app, written.append, clock=Ticks(0.0, 0.0), now=fixed)
    with pytest.raises(RuntimeError):
        run_asgi(mw, client=None)
    assert written == ["2026-11-29T12:00:05Z request ip=unknown method=GET path=/x status=500 "
                       "ms=0"]


def test_middleware_ignores_non_http_and_log_failures():
    calls = []

    async def app(scope, receive, send):
        calls.append(scope["type"])
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": []})

    def broken(_line):
        raise OSError("disco cheio")

    mw = logs.RequestLog(app, broken)
    asyncio.run(mw({"type": "lifespan"}, None, None))
    run_asgi(mw)  # a falha do log não chega à resposta
    assert calls == ["lifespan", "http"]


# ---------------------------------------------------------------- eventos depois do commit


def test_events_reach_the_sink_only_after_commit(tmp_path):
    db = Database(tmp_path / "m.db")
    got = []
    db.audit_sink = got.append
    with db.transaction():
        db.note_audit({"event": "um"})
        assert got == []
    assert got == [{"event": "um"}]
    with pytest.raises(ValueError), db.transaction():
        db.note_audit({"event": "desfeito"})
        raise ValueError
    with db.transaction():
        pass
    assert got == [{"event": "um"}]
    db.close()


def test_without_sink_or_outside_a_transaction_nothing_is_kept(tmp_path):
    db = Database(tmp_path / "m.db")
    db.note_audit({"event": "fora"})
    with db.transaction():
        db.note_audit({"event": "sem destino"})
    got = []
    db.audit_sink = got.append
    db.note_audit({"event": "fora"})
    with db.transaction():
        pass
    assert got == []
    db.close()


def test_sink_failure_does_not_undo_the_transaction(tmp_path):
    db = Database(tmp_path / "m.db")

    def broken(_record):
        raise OSError("disco cheio")

    db.audit_sink = broken
    with db.transaction() as conn:
        conn.execute("CREATE TABLE t (x)")
        db.note_audit({"event": "um"})
    with db.read() as conn:
        assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 0
    db.close()


@pytest.fixture
def env(tmp_path, clock, rng):
    e = ApiEnv(tmp_path, clock, rng)
    yield e
    e.close()


def test_api_flow_logs_requests_and_audit_events_without_secrets(env):
    out = io.StringIO()
    writer = logs.LogWriter(out)
    env.manager.db.audit_sink = writer.event
    env.client = TestClient(create_app(env.manager, limiter=env.limiter,
                                       refusals=env.refusals, request_log=writer))
    token, _ = env.bootstrap_admin()
    code = invites.create(env.ctx, Actor.operator(), project_id="demo").code
    r = env.register(code, 2)
    assert r.status_code == 201, r.text
    env.client.get("/me", headers=bearer(token))
    env.client.get("/admin/devices?token=tsm-s-NAO", headers=bearer(token))
    text = out.getvalue()
    lines = text.splitlines()
    requests = [x for x in lines if " request " in x]
    events = [x.split(" name=", 1)[1].split(" ", 1)[0] for x in lines if " event " in x]
    # admin: desafio, cadastro, desafio e login; segundo: desafio e cadastro; /me; /admin
    assert len(requests) == 8
    assert all(" ip=testclient " in x for x in requests)
    assert any("path=/admin/devices status=200" in x for x in requests)
    with env.ids.repo.read() as tx:
        audited = [r["event"] for r in tx.conn.execute(
            "SELECT event FROM audit_logs ORDER BY id").fetchall()]
    assert events == audited[-len(events):]
    assert {"device_registered", "login"} <= set(events)
    for secret in (token, code, "tsm-s-NAO"):
        assert secret not in text
