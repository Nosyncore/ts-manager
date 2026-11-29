"""Log do Manager como processo: uma linha por requisição e por evento, sem segredos.

``tsm-manager serve`` real (config ``version: 2``, ``LocalProvisioner``), com a saída padrão
capturada; dispositivos com chave e assinatura reais (``identity_http``). Também: a config
com ``test_faults`` recusada fora dos testes e o aviso de workspace grande na listagem.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sqlite3
import subprocess
import sys

import pytest

from tests.identity_seed import Seed
from tests.manager.identity_http import Device, Http
from tests.manager.server import Server, write_config
from tsm_manager.config import load_manager_config
from tsm_manager.services import Manager

pytestmark = pytest.mark.integration

LINE_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (request|event) ")


@pytest.fixture
def srv(tmp_path):
    s = Server(tmp_path / "mgr", projects=("demo",))
    s.cli("migrate")
    s.init_project("demo")
    s.start()
    yield s
    s.stop()


def log_lines(srv: Server) -> list[str]:
    return srv.log.read_text("utf-8", "replace").splitlines()


def test_requests_and_events_are_logged_without_secrets(srv, tmp_path, monkeypatch):
    sent: list[tuple[str, str]] = []
    real = Http.request

    def counted(self, method, path, **kw):
        sent.append((method, path.split("?", 1)[0]))
        return real(self, method, path, **kw)

    monkeypatch.setattr(Http, "request", counted)
    operator = Manager(load_manager_config(srv.cfg))
    seed = Seed(operator.identity, tmp_path / "seed")
    try:
        admin = Device.create(srv.port, tmp_path / "admin", 1, "admin")
        assert admin.register(seed.bootstrap_invite(), display_name="Admin").status == 201
        seed.approve(admin.device_id, admin.fingerprint)  # operador: só no banco
    finally:
        operator.close()
    assert admin.login().status == 200
    inv = admin.post("/admin/invites", {"project": "demo"})
    assert inv.status == 201, inv
    code = inv.body["code"]
    dev = Device.create(srv.port, tmp_path / "dev", 2, "dev")
    assert dev.register(code, display_name="Dev").status == 201
    r = admin.post(f"/admin/requests/{dev.device_id}/approve", {"fingerprint": dev.fingerprint})
    assert r.status == 200, r
    assert dev.login().status == 200
    tokens = (admin.token, dev.token)
    assert dev.get("/me").status == 200
    assert admin.post(f"/admin/devices/{dev.device_id}/revoke").status == 200
    assert dev.login().status == 401  # recusa auditada
    # caminho com quebra de linha e aspas, e um token na query string
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30)
    conn.request("GET", '/x%0Afalso%22=1?token=tsm-s-NAOREGISTRAR')
    assert conn.getresponse().status == 404
    conn.close()
    sent.append(("GET", "/x\nfalso\"=1"))

    lines = log_lines(srv)
    text = "\n".join(lines)
    requests = [x for x in lines if LINE_RE.match(x) and " request " in x[:30]]
    # a espera pela subida (Server.start) consulta /health por fora do contador
    assert any(" method=GET path=/health status=200 " in x for x in requests)
    requests = [x for x in requests if " path=/health " not in x]
    logged = [(re.search(r" method=(\S+)", x).group(1), x) for x in requests]
    assert len(requests) == len(sent), "\n".join(requests)
    for (method, path), (got_method, line) in zip(sent, logged, strict=True):
        assert got_method == method
        shown = re.search(r" path=(\".*?(?<!\\)\"|\S+) status=", line).group(1)
        assert (json.loads(shown) if shown.startswith('"') else shown) == path, line
    assert all(" ip=127.0.0." in x for x in requests)
    assert any(' path="/x\\nfalso\\"=1" status=404 ' in x for x in requests)

    events = [re.search(r" name=(\S+)", x).group(1) for x in lines
              if LINE_RE.match(x) and " event " in x[:30]]
    with sqlite3.connect(srv.database) as db:
        audited = [r[0] for r in db.execute("SELECT event FROM audit_logs ORDER BY id")]
    it = iter(audited)
    assert all(e in it for e in events), (events, audited)  # mesma ordem do banco
    for name in ("invite_created", "device_registered", "approval_started", "device_approved",
                 "login", "device_revoked", "auth_refused"):
        assert name in events, (name, events)
    assert "operator" not in text  # a aprovação do operador ficou só no banco

    secrets = [code, *tokens, "tsm-s-NAOREGISTRAR"]
    for home in (tmp_path / "admin", tmp_path / "dev"):
        for key in home.rglob("*"):
            if key.is_file() and b"PRIVATE KEY" in key.read_bytes():
                secrets += [ln for ln in key.read_text("ascii").splitlines()
                            if ln and "PRIVATE KEY" not in ln]
    assert len(secrets) > 4
    for secret in secrets:
        assert secret not in text, secret


def test_faults_config_refused_without_the_variable(tmp_path):
    cfg = write_config(tmp_path, tmp_path / "srv", test_faults=True, projects=("demo",))
    env = {k: v for k, v in os.environ.items() if k != "TSM_TEST_FAULTS"}
    for args in (["migrate"], ["serve", "--port", "1"]):
        r = subprocess.run([sys.executable, "-m", "tsm_manager", *args, "--config", str(cfg)],
                           capture_output=True, text=True, encoding="utf-8", env=env,
                           timeout=120)
        assert r.returncode == 2, (args, r.stdout, r.stderr)
        assert "config.test_faults: só vale em testes (TSM_TEST_FAULTS=1" in r.stderr
    r = subprocess.run([sys.executable, "-m", "tsm_manager", "migrate", "--config", str(cfg)],
                       capture_output=True, text=True, encoding="utf-8",
                       env={**env, "TSM_TEST_FAULTS": "1"}, timeout=120)
    assert r.returncode == 0, r.stderr
