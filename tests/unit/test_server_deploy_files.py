"""Arquivos da imagem do servidor (``deploy/server/``) conferidos sem Docker.

Lista de capacidades, modelos de config, ``sudoers``, ``sshd_config``, ``Dockerfile`` e o
lock das dependências precisam concordar entre si, com o helper, com o gate e com o
entrypoint; o contêiner real é exercido pelas suítes ``ssh``.
"""

from __future__ import annotations

import json
import re

from tests.conftest import REPO_ROOT
from tests.unit.test_provision_helper import H as HELPER
from tests.unit.test_server_entrypoint import E as ENTRYPOINT
from tests.unit.test_ssh_gate import G as GATE
from tsm_manager import config as MANAGER_CONFIG

DEPLOY = REPO_ROOT / "deploy" / "server"
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "manager"
HELPER_PATH = "/usr/local/libexec/tsm-provision"
GATE_PATH = "/usr/local/libexec/tsm-ssh-gate"
DOCKER_DEFAULT_CAPABILITIES = {
    "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
    "NET_BIND_SERVICE", "NET_RAW", "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SETFCAP"}
FIXED_IDS = {"tsm-manager": 19000, "tsm-devices": 19001, "tsm-readers": 19002,
             "tsm-ws": 19003}


def capabilities() -> list[str]:
    names = []
    for line in (DEPLOY / "capabilities").read_text("utf-8").splitlines():
        name = line.split("#", 1)[0].strip()
        if name:
            names.append(name)
    return names


def directives(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition(" ")
            out.append((key, value.strip()))
    return out


def test_capabilities_are_a_subset_of_the_docker_defaults():
    caps = capabilities()
    assert caps, "lista vazia"
    assert len(caps) == len(set(caps))
    assert all(re.fullmatch(r"[A-Z_]+", c) for c in caps), caps
    assert set(caps) <= DOCKER_DEFAULT_CAPABILITIES
    assert "NET_BIND_SERVICE" not in caps and "NET_RAW" not in caps


def test_provision_template_plus_projects_is_a_valid_helper_config():
    template = json.loads((DEPLOY / "provision.json").read_text("utf-8"))
    assert "projects" not in template
    assert "uid_range" not in template  # vem da config do Manager
    cfg = HELPER.parse_config(json.dumps({**template, "projects": ["demo"],
                                          "uid_range": [20000, 29999]}))
    assert cfg.root == ENTRYPOINT.ROOT
    assert cfg.manager_group == ENTRYPOINT.MANAGER_USER
    assert cfg.keys_dir == "/etc/tsm/authorized_keys"


def test_manager_model_matches_the_image():
    model = json.loads((DEPLOY / "manager.json").read_text("utf-8"))
    template = json.loads((DEPLOY / "provision.json").read_text("utf-8"))
    assert model["version"] == 2
    assert model["root"] == template["root"] == ENTRYPOINT.ROOT
    for key in ENTRYPOINT.SHARED_FIELDS:
        assert model[key] == template[key], key
    assert model["provisioner"] == {"mode": "sudo", "helper": HELPER_PATH,
                                    "uid_range": [20000, 29999]}
    assert model["ssh"]["host_key_files"] == [
        f"{ENTRYPOINT.ROOT}/ssh/{ENTRYPOINT.HOST_KEY}.pub"]
    assert model["ssh"]["devices_group"] == template["devices_group"]
    assert model["ssh"]["port"] == 2222
    # API por TLS em todas as interfaces do contêiner, nos caminhos que o entrypoint confere
    assert model["api"] == {"host": "0.0.0.0", "port": 8443, "tls_cert": ENTRYPOINT.TLS_CERT,
                            "tls_key": ENTRYPOINT.TLS_KEY}
    assert ENTRYPOINT.tls_required(model) is True
    assert [p["id"] for p in model["projects"]] == ["demo"]
    # a config do Manager gera a do helper sem recusa
    data = ENTRYPOINT.provision_for(model, template, frozenset({19000, 19001, 19002, 19003}))
    cfg = HELPER.parse_config(data.decode())
    assert cfg.projects == ("demo",) and cfg.uid_range == (20000, 29999)
    # mesma faixa padrão e mesmos limites no Manager, no entrypoint e no helper
    assert cfg.uid_range == MANAGER_CONFIG.DEFAULT_UID_RANGE == ENTRYPOINT.DEFAULT_UID_RANGE
    assert MANAGER_CONFIG.UID_LIMITS == ENTRYPOINT.UID_LIMITS == HELPER.UID_LIMITS


def test_sudoers_allows_only_the_helper():
    lines = directives((DEPLOY / "sudoers").read_text("utf-8"))
    assert lines == [("tsm-manager", f"ALL=(root) NOPASSWD: {HELPER_PATH}")]


def test_sshd_config_serves_only_device_accounts_through_the_gate():
    items = directives((DEPLOY / "sshd_config").read_text("utf-8"))
    keys = [k for k, _ in items]
    assert "Subsystem" not in keys
    split = keys.index("Match")
    top, block = dict(items[:split]), dict(items[split + 1:])
    template = json.loads((DEPLOY / "provision.json").read_text("utf-8"))
    assert top["HostKey"] == f"{ENTRYPOINT.ROOT}/ssh/{ENTRYPOINT.HOST_KEY}"
    assert keys.count("HostKey") == 1
    assert top["AllowGroups"] == template["devices_group"]
    assert top["AuthorizedKeysFile"] == "none"
    assert top["PermitRootLogin"] == "no" and top["PasswordAuthentication"] == "no"
    assert items[split] == ("Match", f"Group {template['devices_group']}")
    assert block["AuthorizedKeysFile"] == f"{template['keys_dir']}/%u"
    assert block["ForceCommand"] == GATE_PATH
    for key, value in (("PermitUserRC", "no"), ("DisableForwarding", "yes"),
                       ("PermitTTY", "no"), ("AllowTcpForwarding", "no"),
                       ("X11Forwarding", "no"), ("PermitTunnel", "no")):
        assert block[key] == value, key


def test_dockerfile_installs_the_repository_pieces():
    text = (DEPLOY / "Dockerfile").read_text("utf-8")
    assert re.search(r"^FROM ubuntu:24\.04@sha256:[0-9a-f]{64}$", text, re.M)
    copies = re.findall(r"^COPY (\S+) (\S+)$", text, re.M)
    for src, _ in copies:
        if src != "agent/mutagen-agent":
            assert (REPO_ROOT / src).exists(), src
    targets = dict(copies)
    assert targets["server/helper/tsm-provision"] == HELPER_PATH
    assert targets["server/helper/tsm-ssh-gate"] == GATE_PATH
    assert targets["agent/mutagen-agent"] == GATE.AGENT_PATH == HELPER.AGENT_PATH
    assert targets["deploy/server/provision.json"] == ENTRYPOINT.PROVISION_TEMPLATE
    assert targets["deploy/server/tsm-entrypoint"] == "/usr/local/sbin/tsm-entrypoint"
    assert 'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/sbin/tsm-entrypoint"]' in text
    assert re.search(r"^EXPOSE 22 8443$", text, re.M)
    # o openssl do tsm-manager tls vem com o ca-certificates (dependência do pacote)
    assert "ca-certificates" in text
    assert "--require-hashes" in text and "sha256sum -c" in text
    for name, gid in FIXED_IDS.items():
        assert f"groupadd -g {gid} {name}" in text, name
    assert "useradd -u 19000 -g tsm-manager -G tsm-readers,tsm-ws" in text
    for forbidden in ("socat", "tsm-box", "tsm-setup"):
        assert forbidden not in text, forbidden


def test_fixture_derives_from_the_server_image():
    text = (FIXTURE / "Dockerfile").read_text("utf-8")
    assert "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n" in text
    assert sorted(p.name for p in FIXTURE.iterdir()) == ["Dockerfile", "box.sh"]
    assert "tsm-entrypoint prepare" in (FIXTURE / "box.sh").read_text("utf-8")


def _requirements() -> dict[str, tuple[str, list[str]]]:
    reqs: dict[str, tuple[str, list[str]]] = {}
    current = None
    for line in (DEPLOY / "requirements.txt").read_text("utf-8").splitlines():
        line = line.strip().removesuffix("\\").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash=sha256:"):
            assert current is not None
            reqs[current][1].append(line.removeprefix("--hash=sha256:"))
            continue
        m = re.fullmatch(r"([a-z0-9-]+)==([0-9][0-9A-Za-z.]*)", line)
        assert m, line
        current = m.group(1)
        assert current not in reqs, current
        reqs[current] = (m.group(2), [])
    return reqs


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("."))


def test_requirements_are_pinned_with_hashes():
    reqs = _requirements()
    for name, (_, hashes) in reqs.items():
        assert hashes and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes), name
    # compatíveis com as faixas declaradas nos pyproject do servidor
    assert (0, 115) <= _version(reqs["fastapi"][0]) < (1,)
    assert (0, 32) <= _version(reqs["uvicorn"][0]) < (1,)
    assert _version(reqs["setuptools"][0]) >= (69,)
    # a única dependência com código nativo tem wheel para as duas arquiteturas
    assert len(reqs["pydantic-core"][1]) == 2


def unit_file(name: str) -> dict[str, dict[str, str]]:
    """Seções e chaves de uma unit do systemd (sem repetição de chave nos nossos arquivos)."""
    sections: dict[str, dict[str, str]] = {}
    current = None
    for line in (DEPLOY / name).read_text("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1], {})
            continue
        key, _, value = line.partition("=")
        assert current is not None and key not in current, line
        current[key] = value
    return sections


def test_backup_units_call_the_manager_inside_the_container():
    import shlex

    from tsm_manager.cli import build_parser

    service = unit_file("tsm-backup.service")
    assert service["Service"]["Type"] == "oneshot"
    argv = shlex.split(service["Service"]["ExecStart"])
    assert argv[:5] == ["/usr/bin/docker", "exec", "-u", "root", "tsm-server"]
    assert argv[5] == ENTRYPOINT.MANAGER_BIN
    args = build_parser().parse_args(argv[6:])
    assert (args.command, args.config, args.keep, args.with_workspaces) == (
        "backup", ENTRYPOINT.CONFIG_PATH, 7, False)
    assert "docker.service" in service["Unit"]["After"]
    timer = unit_file("tsm-backup.timer")
    assert timer["Timer"] == {"OnCalendar": "*-*-* 04:00:00", "RandomizedDelaySec": "30min",
                              "Persistent": "true", "Unit": "tsm-backup.service"}
    assert timer["Install"]["WantedBy"] == "timers.target"
