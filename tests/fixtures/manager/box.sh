#!/bin/sh
# Apoio de teste do contêiner do Manager (não faz parte da instalação).
#   tsm-box sshd    prepara o estado como na subida do servidor e mantém só o sshd em
#                   primeiro plano (o Manager é iniciado e parado pelos testes)
#   tsm-box reset   encerra o Manager, remove as contas tsm-d-* e suas chaves e recria /srv/ts,
#                   preservando a chave de host em /srv/ts/ssh
set -eu

case "${1:-}" in
  sshd)
    /usr/local/sbin/tsm-entrypoint prepare
    exec /usr/sbin/sshd -D -e
    ;;
  reset)
    pkill -KILL -u tsm-manager 2>/dev/null || true
    for u in $(getent passwd | cut -d: -f1 | grep '^tsm-d-' || true); do
      pkill -KILL -u "$u" 2>/dev/null || true
      userdel -r "$u" 2>/dev/null || true
    done
    rm -f /etc/tsm/authorized_keys/* /etc/tsm/provision.json
    find /srv/ts -mindepth 1 -maxdepth 1 ! -name ssh -exec rm -rf {} +
    chown root:root /srv/ts
    chmod 0755 /srv/ts
    /usr/local/sbin/tsm-entrypoint prepare
    ;;
  *)
    echo "uso: tsm-box sshd | reset" >&2
    exit 2
    ;;
esac
