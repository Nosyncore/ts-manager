"""CA privada e certificado do servidor: ``tsm-manager tls init | renew | status``.

O diretório TLS é o de ``api.tls_cert`` (``tls_key`` fica nele também) e guarda::

    ca.crt          CA privada (P-256, 10 anos)            root:root 0644
    ca/ca.key       chave da CA, só para root              root:root 0700 / 0600
    <tls_cert>      certificado do servidor (825 dias)      root:root 0644
    <tls_key>       chave do servidor                       root:<manager_group> 0640

O ``serve`` roda como o usuário do Manager e lê só o certificado e a chave do servidor; a
chave da CA fica fora do backup e é usada só pelo ``tls renew`` (root). O certificado do
servidor leva os IPs e nomes pedidos no SAN, com as extensões que o Python ≥ 3.13 exige na
verificação estrita (``basicConstraints`` crítico, ``keyUsage``, SKI e AKI).

Tudo é gerado pelo ``openssl`` (lista de argumentos, sem shell) num diretório temporário
dentro do diretório TLS e movido para o lugar no fim: uma falha não deixa metade. Em POSIX
precisa rodar como root; no Windows (testes), sem donos.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from tsm_common.x509 import fingerprint, single_certificate
from tsm_manager.config import ManagerConfig, valid_host

CA_CERT = "ca.crt"
CA_DIR = "ca"
CA_KEY = "ca.key"
CA_DAYS = 3650
SERVER_DAYS = 825
WARN_DAYS = 30
CURVE = "P-256"
DIR_MODE, CA_DIR_MODE = 0o755, 0o700
CERT_MODE, SERVER_KEY_MODE, CA_KEY_MODE = 0o644, 0o640, 0o600
CA_EXTENSIONS = ("basicConstraints=critical,CA:TRUE,pathlen:0",
                 "keyUsage=critical,keyCertSign,cRLSign",
                 "subjectKeyIdentifier=hash")
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_PROBLEMS = 0, 1, 2, 3


class TlsError(Exception):
    """Recusa ou falha de um comando ``tls``, com o código de saída."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


Runner = Callable[[list[str]], subprocess.CompletedProcess]


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)


@dataclass
class Platform:
    """Donos e privilégio (POSIX); no Windows não há donos a aplicar."""

    posix: bool = os.name == "posix"

    def is_root(self) -> bool:
        return not self.posix or os.geteuid() == 0

    def group_id(self, name: str) -> int:
        import grp

        try:
            return grp.getgrnam(name).gr_gid
        except KeyError as exc:
            raise TlsError(EXIT_USAGE, f"grupo ausente: {name}") from exc

    def set_owner(self, path: Path, uid: int, gid: int, mode: int) -> None:
        if self.posix:
            os.chown(path, uid, gid, follow_symlinks=False)
        os.chmod(path, mode)


@dataclass(frozen=True)
class Layout:
    dir: Path
    cert: Path
    key: Path
    ca_cert: Path
    ca_dir: Path
    ca_key: Path
    manager_group: str

    @classmethod
    def of(cls, cfg: ManagerConfig) -> Layout:
        api = cfg.api
        if api.tls_cert is None or api.tls_key is None:
            raise TlsError(EXIT_USAGE, "config sem api.tls_cert e api.tls_key")
        d = api.tls_cert.parent
        return cls(d, api.tls_cert, api.tls_key, d / CA_CERT, d / CA_DIR, d / CA_DIR / CA_KEY,
                   cfg.provisioner.manager_group)

    def files(self) -> tuple[Path, ...]:
        return (self.ca_cert, self.ca_key, self.cert, self.key)


@dataclass(frozen=True)
class San:
    ips: tuple[str, ...] = ()
    names: tuple[str, ...] = ()

    @classmethod
    def parse(cls, ips: Sequence[str], names: Sequence[str]) -> San:
        out_ips: list[str] = []
        for raw in ips:
            try:
                out_ips.append(str(ipaddress.ip_address(raw)))
            except ValueError as exc:
                raise TlsError(EXIT_USAGE, f"--ip inválido: {raw!r}") from exc
        for name in names:
            if not valid_host(name) or _is_ip(name):
                raise TlsError(EXIT_USAGE, f"--dns inválido: {name!r}")
        san = cls(tuple(dict.fromkeys(out_ips)), tuple(dict.fromkeys(names)))
        if not san.ips and not san.names:
            raise TlsError(EXIT_USAGE, "informe ao menos um --ip ou --dns")
        return san

    def extension(self) -> str:
        return ",".join([f"IP:{i}" for i in self.ips] + [f"DNS:{n}" for n in self.names])

    def describe(self) -> str:
        return ", ".join([*self.ips, *self.names])

    @property
    def common_name(self) -> str:
        return (self.ips or self.names)[0]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def server_extensions(san: San) -> str:
    return ("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName={san.extension()}\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always\n")


@dataclass
class Openssl:
    executable: str
    run: Runner = field(default=_run)

    def __call__(self, *args: str) -> str:
        argv = [self.executable, *args]
        try:
            done = self.run(argv)
        except FileNotFoundError as exc:
            raise TlsError(EXIT_FAIL, f"openssl não encontrado: {self.executable} "
                                      "(api.openssl na config)") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise TlsError(EXIT_FAIL, f"openssl não executou: {exc}") from exc
        if done.returncode != 0:
            detail = (done.stderr or "").strip().splitlines()
            raise TlsError(EXIT_FAIL, f"openssl {args[0]} falhou (código {done.returncode})"
                                      + (f": {detail[-1]}" if detail else ""))
        return done.stdout or ""


# ---------------------------------------------------------------- geração


@dataclass(frozen=True)
class Issued:
    san: San
    not_after: str
    ca_fingerprint: str


def _new_key(openssl: Openssl, path: Path) -> None:
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{CURVE}",
            "-out", str(path))


def _issue_server(openssl: Openssl, work: Path, ca_cert: Path, ca_key: Path, san: San,
                  days: int) -> None:
    _new_key(openssl, work / "server.key")
    openssl("req", "-new", "-key", str(work / "server.key"), "-subj", f"/CN={san.common_name}",
            "-out", str(work / "server.csr"))
    (work / "server.ext").write_text(server_extensions(san), encoding="ascii")
    openssl("x509", "-req", "-in", str(work / "server.csr"), "-CA", str(ca_cert),
            "-CAkey", str(ca_key), "-sha256", "-days", str(days),
            "-set_serial", "0x" + secrets.token_hex(16), "-extfile", str(work / "server.ext"),
            "-out", str(work / "server.crt"))


def _workdir(layout: Layout) -> Path:
    return Path(tempfile.mkdtemp(prefix=".tls-", dir=layout.dir))


def _ensure_dir(layout: Layout, platform: Platform) -> None:
    if layout.dir.is_symlink() or (layout.dir.exists() and not layout.dir.is_dir()):
        raise TlsError(EXIT_PROBLEMS, f"{layout.dir} existe e não é diretório")
    if not layout.dir.exists():
        layout.dir.mkdir(mode=0o700, parents=False)
        platform.set_owner(layout.dir, 0, 0, DIR_MODE)


def _not_after(openssl: Openssl, cert: Path) -> str:
    out = openssl("x509", "-in", str(cert), "-noout", "-enddate").strip()
    return out.split("=", 1)[1] if "=" in out else out


def _check_root(platform: Platform, verb: str) -> None:
    if not platform.is_root():
        raise TlsError(EXIT_USAGE, f"tls {verb} precisa rodar como root (no contêiner: "
                                   "docker exec ou docker run --rm, usuário padrão)")


def init(cfg: ManagerConfig, san: San, *, openssl: Openssl | None = None,
         platform: Platform | None = None, today: Callable[[], str] | None = None) -> Issued:
    layout = Layout.of(cfg)
    platform = platform or Platform()
    openssl = openssl or Openssl(cfg.api.openssl)
    _check_root(platform, "init")
    present = [str(p) for p in layout.files() if p.exists() or p.is_symlink()]
    if present or layout.ca_dir.exists():
        raise TlsError(EXIT_PROBLEMS, f"já existe: {', '.join(present) or layout.ca_dir}; "
                                      "para um certificado novo com a mesma CA, use tls renew")
    gid = platform.group_id(layout.manager_group) if platform.posix else 0
    _ensure_dir(layout, platform)
    work = _workdir(layout)
    try:
        stamp = (today or (lambda: datetime.now(UTC).strftime("%Y-%m-%d")))()
        _new_key(openssl, work / "ca.key")
        ext: list[str] = []
        for e in CA_EXTENSIONS:
            ext += ["-addext", e]
        openssl("req", "-x509", "-new", "-key", str(work / "ca.key"), "-sha256",
                "-days", str(CA_DAYS), "-subj", f"/CN=TS Manager CA {stamp}",
                "-set_serial", "0x" + secrets.token_hex(16), *ext, "-out", str(work / "ca.crt"))
        _issue_server(openssl, work, work / "ca.crt", work / "ca.key", san, SERVER_DAYS)
        platform.set_owner(work / "ca.key", 0, 0, CA_KEY_MODE)
        platform.set_owner(work / "ca.crt", 0, 0, CERT_MODE)
        platform.set_owner(work / "server.key", 0, gid, SERVER_KEY_MODE)
        platform.set_owner(work / "server.crt", 0, 0, CERT_MODE)
        not_after = _not_after(openssl, work / "server.crt")
        ca_print = fingerprint(single_certificate((work / "ca.crt").read_bytes()))
        layout.ca_dir.mkdir(mode=0o700)
        platform.set_owner(layout.ca_dir, 0, 0, CA_DIR_MODE)
        os.replace(work / "ca.key", layout.ca_key)
        os.replace(work / "ca.crt", layout.ca_cert)
        os.replace(work / "server.key", layout.key)
        os.replace(work / "server.crt", layout.cert)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return Issued(san, not_after, ca_print)


def current_san(openssl: Openssl, cert: Path) -> San:
    """SAN do certificado atual (``IP Address:``/``DNS:`` do ``openssl x509 -ext``)."""
    out = openssl("x509", "-in", str(cert), "-noout", "-ext", "subjectAltName")
    ips: list[str] = []
    names: list[str] = []
    for line in out.splitlines()[1:]:
        for item in line.split(","):
            kind, _, value = item.strip().partition(":")
            if kind == "IP Address":
                ips.append(value.strip())
            elif kind == "DNS":
                names.append(value.strip())
    return San.parse(ips, names)


def renew(cfg: ManagerConfig, san: San | None, *, openssl: Openssl | None = None,
          platform: Platform | None = None) -> Issued:
    layout = Layout.of(cfg)
    platform = platform or Platform()
    openssl = openssl or Openssl(cfg.api.openssl)
    _check_root(platform, "renew")
    for path, what in ((layout.ca_cert, "certificado da CA"), (layout.ca_key, "chave da CA")):
        if not path.is_file():
            raise TlsError(EXIT_PROBLEMS, f"{what} ausente: {path}"
                           + ("; traga de volta a cópia guardada fora do servidor"
                              if path == layout.ca_key else "; gere com tls init"))
    if san is None:
        if not layout.cert.is_file():
            raise TlsError(EXIT_USAGE, f"{layout.cert} ausente: informe --ip ou --dns")
        san = current_san(openssl, layout.cert)
    gid = platform.group_id(layout.manager_group) if platform.posix else 0
    work = _workdir(layout)
    try:
        _issue_server(openssl, work, layout.ca_cert, layout.ca_key, san, SERVER_DAYS)
        platform.set_owner(work / "server.key", 0, gid, SERVER_KEY_MODE)
        platform.set_owner(work / "server.crt", 0, 0, CERT_MODE)
        not_after = _not_after(openssl, work / "server.crt")
        os.replace(work / "server.key", layout.key)
        os.replace(work / "server.crt", layout.cert)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    ca_print = fingerprint(single_certificate(layout.ca_cert.read_bytes()))
    return Issued(san, not_after, ca_print)


# ---------------------------------------------------------------- status


@dataclass
class Status:
    lines: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _days_left(not_after: str, now: float) -> int:
    return int((ssl.cert_time_to_seconds(not_after) - now) // 86_400)


def status(cfg: ManagerConfig, *, openssl: Openssl | None = None,
           now: Callable[[], float] = time.time) -> Status:
    layout = Layout.of(cfg)
    openssl = openssl or Openssl(cfg.api.openssl)
    st = Status()
    st.lines.append(f"diretório: {layout.dir}")
    if not layout.ca_cert.is_file():
        st.problems.append(f"certificado da CA ausente: {layout.ca_cert}; gere com tls init")
        return st
    ca_pem = single_certificate(layout.ca_cert.read_bytes())
    ca_subject = openssl("x509", "-in", str(layout.ca_cert), "-noout", "-subject").strip()
    ca_end = _not_after(openssl, layout.ca_cert)
    st.lines.append(f"CA: {ca_subject.partition('=')[2].strip() or ca_subject}")
    st.lines.append(f"CA fingerprint: {fingerprint(ca_pem)}")
    ca_days = _days_left(ca_end, now())
    st.lines.append(f"CA válida até: {ca_end} ({ca_days} dia(s))")
    if ca_days < 0:
        st.problems.append("certificado da CA vencido")
    st.lines.append("chave da CA: " + ("presente" if layout.ca_key.is_file() else
                                       "ausente (traga a cópia para renovar)"))
    for path, what in ((layout.cert, "certificado do servidor"), (layout.key,
                                                                  "chave do servidor")):
        if not path.is_file():
            st.problems.append(f"{what} ausente: {path}")
    if st.problems:
        return st
    end = _not_after(openssl, layout.cert)
    days = _days_left(end, now())
    st.lines.append(f"servidor: {current_san(openssl, layout.cert).describe()}")
    st.lines.append(f"servidor válido até: {end} ({days} dia(s))")
    if days < 0:
        st.problems.append("certificado do servidor vencido; renove com tls renew")
    elif days < WARN_DAYS:
        st.warnings.append(f"certificado do servidor vence em {days} dia(s); renove com "
                           "tls renew")
    try:
        openssl("verify", "-CAfile", str(layout.ca_cert), str(layout.cert))
    except TlsError:
        st.problems.append("certificado do servidor não foi emitido por esta CA")
    try:
        cert_pub = openssl("x509", "-in", str(layout.cert), "-noout", "-pubkey")
        key_pub = openssl("pkey", "-in", str(layout.key), "-pubout")
    except TlsError as exc:
        st.problems.append(f"chave do servidor ilegível: {exc}")
    else:
        if cert_pub.strip() != key_pub.strip():
            st.problems.append("chave do servidor não corresponde ao certificado")
    return st
