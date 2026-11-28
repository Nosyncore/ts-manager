# Manager e contas SSH de dispositivo no alvo de teste (linux/arm64, Ubuntu 24.04).
# Contexto de build montado pelo teste: common/ e server/ do repositório + esta pasta.
#
# - grupos fixos tsm-devices, tsm-readers e tsm-ws; o Manager (tsm-manager) só em
#   tsm-readers e tsm-ws;
# - helper root em /usr/local/libexec/tsm-provision (root:root 0755), chamado pelo
#   Manager com sudo -n (sudoers restrito ao caminho), config em /etc/tsm/provision.json;
# - sshd: AllowGroups tsm-devices, chaves autorizadas em /etc/tsm/authorized_keys/<conta>
#   (bloco Match Group), UsePAM yes como no Ubuntu, só a chave de host Ed25519, sem SFTP;
# - gate de comandos em /usr/local/libexec/tsm-ssh-gate (ForceCommand das contas de
#   dispositivo) e agente Mutagen fixado em /usr/local/lib/tsm/mutagen-agent, conferido
#   pelo hash recebido em AGENT_SHA256 (o teste extrai o agente do pacote fixado);
# - capsh (libcap2-bin) para conferir as capacidades do contêiner.
# Sem as contas antigas (tsm-dev-*): elas ficam só na imagem tests/fixtures/sshd.
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-sftp-server sudo python3 python3-venv git socat procps \
      ca-certificates libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd tsm-devices \
 && groupadd tsm-readers \
 && groupadd tsm-ws \
 && useradd -m -s /usr/sbin/nologin tsm-manager \
 && usermod -G tsm-readers,tsm-ws tsm-manager \
 && mkdir -p /run/sshd \
 && rm -f /etc/ssh/ssh_host_* \
 && ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key

COPY manager/sshd_config /etc/ssh/sshd_config
COPY manager/sudoers /etc/sudoers.d/tsm-provision
COPY manager/provision.json /etc/tsm/provision.json
COPY manager/box.sh /usr/local/sbin/tsm-box
COPY server/helper/tsm-provision /usr/local/libexec/tsm-provision
COPY server/helper/tsm-ssh-gate /usr/local/libexec/tsm-ssh-gate
COPY agent/mutagen-agent /usr/local/lib/tsm/mutagen-agent

ARG AGENT_SHA256
RUN test -n "$AGENT_SHA256" \
 && echo "$AGENT_SHA256  /usr/local/lib/tsm/mutagen-agent" | sha256sum -c - \
 && chown root:root /etc/sudoers.d/tsm-provision /etc/tsm/provision.json \
      /usr/local/libexec/tsm-provision /usr/local/libexec/tsm-ssh-gate \
      /usr/local/sbin/tsm-box /usr/local/lib/tsm /usr/local/lib/tsm/mutagen-agent \
 && chmod 0440 /etc/sudoers.d/tsm-provision \
 && chmod 0755 /etc/tsm /usr/local/libexec/tsm-provision /usr/local/libexec/tsm-ssh-gate \
      /usr/local/sbin/tsm-box /usr/local/lib/tsm /usr/local/lib/tsm/mutagen-agent \
 && chmod 0644 /etc/tsm/provision.json \
 && install -d -o root -g root -m 0755 /etc/tsm/authorized_keys \
 && visudo -cf /etc/sudoers.d/tsm-provision \
 && sshd -t

COPY common /opt/tsm-src/common
COPY server /opt/tsm-src/server
RUN python3 -m venv /opt/tsm-venv \
 && /opt/tsm-venv/bin/pip install --no-cache-dir /opt/tsm-src/common /opt/tsm-src/server

VOLUME /srv/ts
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
