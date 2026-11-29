"""Certificados de teste gerados pelo ``openssl`` uma vez por sessão (nada fica no repositório).

CA P-256, certificado do servidor para ``IP:127.0.0.1`` emitido por ela, a chave do
servidor, uma segunda chave que não corresponde ao certificado e os fingerprints calculados
pelo próprio ``openssl`` (para conferir o cálculo em Python).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from tsm_manager.config import default_openssl

SERVER_EXT = ("basicConstraints=critical,CA:FALSE\n"
              "keyUsage=critical,digitalSignature\n"
              "extendedKeyUsage=serverAuth\n"
              "subjectAltName=IP:127.0.0.1\n"
              "subjectKeyIdentifier=hash\n"
              "authorityKeyIdentifier=keyid:always\n")


@dataclass(frozen=True)
class CertSet:
    dir: Path
    ca_cert: Path
    cert: Path
    key: Path
    other_key: Path
    ca_fingerprint: str
    openssl: str


def make_certs(d: Path, openssl: str) -> CertSet:
    def run(*args: str) -> str:
        return subprocess.run([openssl, *args], check=True, capture_output=True,
                              text=True).stdout

    def key(path: Path) -> None:
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-out", str(path))

    d.mkdir(parents=True, exist_ok=True)
    key(d / "ca.key")
    run("req", "-x509", "-new", "-key", str(d / "ca.key"), "-sha256", "-days", "3650",
        "-subj", "/CN=TS Manager CA de teste", "-out", str(d / "ca.crt"),
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash")
    key(d / "server.key")
    key(d / "other.key")
    run("req", "-new", "-key", str(d / "server.key"), "-subj", "/CN=127.0.0.1",
        "-out", str(d / "server.csr"))
    (d / "server.ext").write_text(SERVER_EXT, encoding="ascii")
    run("x509", "-req", "-in", str(d / "server.csr"), "-CA", str(d / "ca.crt"),
        "-CAkey", str(d / "ca.key"), "-sha256", "-days", "3650", "-set_serial", "0x" + "5e" * 16,
        "-extfile", str(d / "server.ext"), "-out", str(d / "server.crt"))
    out = run("x509", "-in", str(d / "ca.crt"), "-noout", "-fingerprint", "-sha256")
    return CertSet(d, d / "ca.crt", d / "server.crt", d / "server.key", d / "other.key",
                   "SHA256:" + out.strip().split("=", 1)[1], openssl)


@pytest.fixture(scope="session")
def test_certs(tmp_path_factory) -> CertSet:
    return make_certs(tmp_path_factory.mktemp("tls"), default_openssl())
