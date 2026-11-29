"""tsm-manager tls init | renew | status: openssl real, donos e falhas com executor falso."""

from __future__ import annotations

import io
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tsm_common.x509 import fingerprint, single_certificate
from tsm_manager import tls
from tsm_manager.cli import EXIT_CONFIG, EXIT_FAIL, EXIT_OK, EXIT_PROBLEMS, run
from tsm_manager.config import load_manager_config

DAY = 86_400


@dataclass
class FakePlatform(tls.Platform):
    root: bool = True
    owners: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    posix: bool = True

    def is_root(self) -> bool:
        return self.root

    def group_id(self, name: str) -> int:
        if name != "tsm-manager":
            raise tls.TlsError(tls.EXIT_USAGE, f"grupo ausente: {name}")
        return 1001

    def set_owner(self, path: Path, uid: int, gid: int, mode: int) -> None:
        self.owners[path.name] = (uid, gid, mode)


@pytest.fixture
def cfg_path(tmp_path):
    (tmp_path / "srv").mkdir()
    tls_dir = tmp_path / "srv" / "tls"
    raw = {"version": 2, "root": "srv", "shared_group": "tsm-readers",
           "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
           "projects": [{"id": "demo"}],
           "api": {"host": "127.0.0.1", "tls_cert": str(tls_dir / "server.crt"),
                   "tls_key": str(tls_dir / "server.key")}}
    path = tmp_path / "manager.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


@pytest.fixture
def cfg(cfg_path, test_certs):
    raw = json.loads(cfg_path.read_text("utf-8"))
    raw["api"]["openssl"] = test_certs.openssl
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")
    return load_manager_config(cfg_path)


def layout(cfg) -> tls.Layout:
    return tls.Layout.of(cfg)


def san(*ips: str, dns: tuple[str, ...] = ()) -> tls.San:
    return tls.San.parse(list(ips), list(dns))


# ------------------------------------------------------------------ init


def test_init_creates_ca_and_server_certificate(cfg):
    platform = FakePlatform()
    issued = tls.init(cfg, san("127.0.0.1", "192.0.2.10", dns=("ts.local",)),
                      platform=platform, today=lambda: "2026-11-29")
    lay = layout(cfg)
    assert all(p.is_file() for p in lay.files())
    assert sorted(p.name for p in lay.dir.iterdir()) == ["ca", "ca.crt", "server.crt",
                                                         "server.key"]
    assert issued.ca_fingerprint == fingerprint(single_certificate(lay.ca_cert.read_bytes()))
    assert issued.san == tls.San(("127.0.0.1", "192.0.2.10"), ("ts.local",))
    assert platform.owners == {
        "tls": (0, 0, 0o755), "ca": (0, 0, 0o700), "ca.key": (0, 0, 0o600),
        "ca.crt": (0, 0, 0o644), "server.key": (0, 1001, 0o640), "server.crt": (0, 0, 0o644)}
    openssl = tls.Openssl(cfg.api.openssl)
    text = openssl("x509", "-in", str(lay.cert), "-noout", "-text")
    for fragment in ("IP Address:127.0.0.1", "IP Address:192.0.2.10", "DNS:ts.local",
                     "CA:FALSE", "TLS Web Server Authentication", "Digital Signature",
                     "X509v3 Authority Key Identifier", "prime256v1"):
        assert fragment in text, fragment
    ca_text = openssl("x509", "-in", str(lay.ca_cert), "-noout", "-text")
    for fragment in ("CA:TRUE, pathlen:0", "Certificate Sign, CRL Sign",
                     "CN=TS Manager CA 2026-11-29", "X509v3 Subject Key Identifier"):
        assert fragment in ca_text, fragment
    openssl("verify", "-CAfile", str(lay.ca_cert), str(lay.cert))


def test_init_refuses_existing_files_and_non_root(cfg):
    with pytest.raises(tls.TlsError) as exc:
        tls.init(cfg, san("127.0.0.1"), platform=FakePlatform(root=False))
    assert exc.value.code == tls.EXIT_USAGE and "root" in str(exc.value)
    tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())
    before = {p: p.read_bytes() for p in layout(cfg).files()}
    with pytest.raises(tls.TlsError) as exc:
        tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())
    assert exc.value.code == tls.EXIT_PROBLEMS and "tls renew" in str(exc.value)
    assert {p: p.read_bytes() for p in layout(cfg).files()} == before


def test_init_refuses_a_leftover_ca_dir_and_a_file_in_place_of_the_dir(cfg):
    lay = layout(cfg)
    lay.ca_dir.mkdir(parents=True)
    with pytest.raises(tls.TlsError, match="já existe"):
        tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())
    lay.ca_dir.rmdir()
    lay.dir.rmdir()
    lay.dir.write_text("x", encoding="ascii")
    with pytest.raises(tls.TlsError, match="não é diretório"):
        tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())


def test_openssl_failure_leaves_nothing(cfg):
    calls = []

    def failing(argv):
        calls.append(argv[1])
        if argv[1] == "x509":
            return subprocess.CompletedProcess(argv, 1, "", "erro um\nerro final\n")
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    with pytest.raises(tls.TlsError) as exc:
        tls.init(cfg, san("127.0.0.1"), openssl=tls.Openssl(cfg.api.openssl, failing),
                 platform=FakePlatform())
    assert exc.value.code == tls.EXIT_FAIL and "x509 falhou (código 1): erro final" in str(
        exc.value)
    lay = layout(cfg)
    assert list(lay.dir.iterdir()) == []
    assert calls == ["genpkey", "req", "genpkey", "req", "x509"]


def test_openssl_missing_or_broken(cfg):
    def missing(argv):
        raise FileNotFoundError(argv[0])

    def broken(argv):
        raise subprocess.TimeoutExpired(argv, 60)

    for runner, fragment in ((missing, "não encontrado"), (broken, "não executou")):
        with pytest.raises(tls.TlsError, match=fragment):
            tls.Openssl("/x/openssl", runner)("version")
    quiet = tls.Openssl("/x", lambda a: subprocess.CompletedProcess(a, 2, "", ""))
    with pytest.raises(tls.TlsError, match=r"version falhou \(código 2\)$"):
        quiet("version")


def test_missing_manager_group(cfg_path, test_certs):
    raw = json.loads(cfg_path.read_text("utf-8"))
    raw["api"]["openssl"] = test_certs.openssl
    raw["provisioner"]["manager_group"] = "outro"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(tls.TlsError, match="grupo ausente: outro"):
        tls.init(load_manager_config(cfg_path), san("127.0.0.1"), platform=FakePlatform())


def test_config_without_tls(tmp_path):
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"version": 2, "root": "srv", "shared_group": "tsm-readers",
                                "workspace_group": "tsm-ws", "provisioner": {"mode": "local"},
                                "projects": [{"id": "demo"}]}), encoding="utf-8")
    with pytest.raises(tls.TlsError, match="sem api.tls_cert"):
        tls.Layout.of(load_manager_config(path))


@pytest.mark.parametrize("ips, names, fragment", [
    (["300.1.1.1"], [], "--ip inválido"),
    ([], ["a b"], "--dns inválido"),
    ([], ["10.0.0.1"], "--dns inválido"),
    ([], [], "ao menos um"),
])
def test_san_refusals(ips, names, fragment):
    with pytest.raises(tls.TlsError, match=fragment):
        tls.San.parse(ips, names)


def test_san_normalizes_and_deduplicates():
    s = tls.San.parse(["::1", "0:0:0:0:0:0:0:1", "127.0.0.1"], ["a.b", "a.b"])
    assert s == tls.San(("::1", "127.0.0.1"), ("a.b",))
    assert s.extension() == "IP:::1,IP:127.0.0.1,DNS:a.b" and s.common_name == "::1"
    assert tls.San((), ("ts.local",)).common_name == "ts.local"


# ------------------------------------------------------------------ renew


def test_renew_keeps_the_ca_and_the_san(cfg):
    tls.init(cfg, san("127.0.0.1", dns=("ts.local",)), platform=FakePlatform())
    lay = layout(cfg)
    ca_before = lay.ca_cert.read_bytes(), lay.ca_key.read_bytes()
    cert_before, key_before = lay.cert.read_bytes(), lay.key.read_bytes()
    platform = FakePlatform()
    issued = tls.renew(cfg, None, platform=platform)
    assert issued.san == tls.San(("127.0.0.1",), ("ts.local",))
    assert (lay.ca_cert.read_bytes(), lay.ca_key.read_bytes()) == ca_before
    assert lay.cert.read_bytes() != cert_before and lay.key.read_bytes() != key_before
    assert platform.owners == {"server.key": (0, 1001, 0o640), "server.crt": (0, 0, 0o644)}
    issued = tls.renew(cfg, san("192.0.2.20"), platform=FakePlatform())
    assert tls.current_san(tls.Openssl(cfg.api.openssl), lay.cert) == tls.San(("192.0.2.20",))
    assert sorted(p.name for p in lay.dir.iterdir()) == ["ca", "ca.crt", "server.crt",
                                                         "server.key"]


def test_renew_refusals(cfg):
    with pytest.raises(tls.TlsError, match="certificado da CA ausente.*tls init"):
        tls.renew(cfg, None, platform=FakePlatform())
    tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())
    lay = layout(cfg)
    with pytest.raises(tls.TlsError, match="root"):
        tls.renew(cfg, None, platform=FakePlatform(root=False))
    lay.cert.unlink()
    with pytest.raises(tls.TlsError) as exc:
        tls.renew(cfg, None, platform=FakePlatform())
    assert exc.value.code == tls.EXIT_USAGE and "--ip" in str(exc.value)
    key = lay.ca_key.read_bytes()
    lay.ca_key.unlink()
    with pytest.raises(tls.TlsError, match="chave da CA ausente.*fora do servidor"):
        tls.renew(cfg, san("127.0.0.1"), platform=FakePlatform())
    lay.ca_key.write_bytes(key)
    tls.renew(cfg, san("127.0.0.1"), platform=FakePlatform())


# ------------------------------------------------------------------ status


def test_status_ok_and_problems(cfg):
    st = tls.status(cfg)
    assert st.problems == [f"certificado da CA ausente: {layout(cfg).ca_cert}; gere com "
                           "tls init"]
    issued = tls.init(cfg, san("127.0.0.1"), platform=FakePlatform(), today=lambda: "hoje")
    st = tls.status(cfg)
    assert st.problems == [] and st.warnings == []
    text = "\n".join(st.lines)
    assert f"CA fingerprint: {issued.ca_fingerprint}" in text
    assert "CA: CN=TS Manager CA hoje" in text and "chave da CA: presente" in text
    assert "servidor: 127.0.0.1" in text and "(824 dia(s))" in text

    lay = layout(cfg)
    lay.ca_key.unlink()
    assert "chave da CA: ausente (traga a cópia para renovar)" in tls.status(cfg).lines
    lay.key.write_bytes(Path(cfg.api.tls_key).read_bytes())  # mesma chave: ok


def test_status_detects_wrong_key_other_ca_and_expiry(cfg, test_certs):
    import time

    tls.init(cfg, san("127.0.0.1"), platform=FakePlatform())
    lay = layout(cfg)
    lay.key.write_bytes(test_certs.other_key.read_bytes())
    assert "chave do servidor não corresponde ao certificado" in tls.status(cfg).problems
    lay.cert.write_bytes(test_certs.cert.read_bytes())
    lay.key.write_bytes(test_certs.key.read_bytes())
    assert tls.status(cfg).problems == ["certificado do servidor não foi emitido por esta CA"]

    lay.key.write_bytes(b"lixo")
    assert any("chave do servidor ilegível" in p for p in tls.status(cfg).problems)
    lay.key.write_bytes(test_certs.key.read_bytes())

    tls.renew(cfg, None, platform=FakePlatform())
    soon = tls.status(cfg, now=lambda: time.time() + 800 * DAY)
    assert soon.problems == [] and soon.warnings and "vence em" in soon.warnings[0]
    late = tls.status(cfg, now=lambda: time.time() + 900 * DAY)
    assert "certificado do servidor vencido; renove com tls renew" in late.problems
    ancient = tls.status(cfg, now=lambda: time.time() + 4000 * DAY)
    assert "certificado da CA vencido" in ancient.problems
    lay.cert.unlink()
    assert any("certificado do servidor ausente" in p for p in tls.status(cfg).problems)


# ------------------------------------------------------------------ CLI


def cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = run(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


def test_cli_tls(cfg, cfg_path, monkeypatch):
    monkeypatch.setattr(tls, "Platform", FakePlatform)
    c = str(cfg_path)
    code, out, _ = cli("tls", "status", "--config", c)
    assert code == EXIT_PROBLEMS and "problema: certificado da CA ausente" in out
    code, _, err = cli("tls", "init", "--config", c)
    assert code == EXIT_CONFIG and "ao menos um --ip" in err
    code, out, _ = cli("tls", "init", "--config", c, "--ip", "127.0.0.1", "--dns", "ts.local")
    assert code == EXIT_OK and "CA criada em" in out and "guarde uma cópia" in out
    assert "servidor: 127.0.0.1, ts.local, válido até" in out and "CA fingerprint: SHA256:" in out
    code, _, err = cli("tls", "init", "--config", c, "--ip", "127.0.0.1")
    assert code == EXIT_PROBLEMS and "tls renew" in err
    code, out, _ = cli("tls", "renew", "--config", c)
    assert code == EXIT_OK and "reinicie o serviço" in out
    code, out, _ = cli("tls", "status", "--config", c)
    assert code == EXIT_OK and out.endswith("tls: ok\n")
    code, _, err = cli("tls", "renew", "--config", c, "--ip", "x")
    assert code == EXIT_CONFIG and "--ip inválido" in err


def test_cli_tls_warning_and_system_error(cfg, cfg_path, monkeypatch):
    monkeypatch.setattr(tls, "Platform", FakePlatform)
    c = str(cfg_path)
    cli("tls", "init", "--config", c, "--ip", "127.0.0.1")
    monkeypatch.setattr(tls, "status", lambda _cfg: tls.Status(["linha"], [], ["perto"]))
    code, out, _ = cli("tls", "status", "--config", c)
    assert code == EXIT_OK and out == "linha\naviso: perto\ntls: ok\n"

    def explode(*a, **k):
        raise PermissionError(13, "negado")

    monkeypatch.setattr(tls, "renew", explode)
    code, _, err = cli("tls", "renew", "--config", c)
    assert code == EXIT_FAIL and "tls:" in err


def test_real_platform_on_this_system(tmp_path):
    p = tls.Platform()
    assert p.is_root() is (not p.posix or __import__("os").geteuid() == 0)
    f = tmp_path / "f"
    f.write_text("x", encoding="ascii")
    if not p.posix:
        p.set_owner(f, 0, 0, 0o644)  # sem donos no Windows: só o modo
        with pytest.raises(Exception):  # noqa: B017 - grp não existe no Windows
            p.group_id("tsm-manager")
