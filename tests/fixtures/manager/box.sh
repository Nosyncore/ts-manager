#!/bin/sh
# Apoio de teste do contêiner do Manager (não faz parte da instalação).
#   tsm-box reset   encerra o Manager, remove as contas tsm-d-* e suas chaves e recria /srv/ts
set -eu

case "${1:-}" in
  reset)
    pkill -KILL -u tsm-manager 2>/dev/null || true
    for u in $(getent passwd | cut -d: -f1 | grep '^tsm-d-' || true); do
      pkill -KILL -u "$u" 2>/dev/null || true
      userdel -r "$u" 2>/dev/null || true
    done
    rm -f /etc/tsm/authorized_keys/* /etc/tsm/manager.json
    find /srv/ts -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    chown root:root /srv/ts
    chmod 0755 /srv/ts
    install -d -o tsm-manager -g tsm-manager -m 0700 /srv/ts/manager
    install -d -o tsm-manager -g tsm-manager -m 0755 /srv/ts/projects
    ;;
  *)
    echo "uso: tsm-box reset" >&2
    exit 2
    ;;
esac
