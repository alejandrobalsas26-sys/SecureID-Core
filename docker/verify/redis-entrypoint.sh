#!/bin/sh
# Minimal emulation of the official redis image entrypoint (drop to uid 999).
set -e
if [ "$(id -u)" = 0 ]; then
  chown -R redis /data
  exec setpriv --reuid=999 --regid="$(id -g redis)" --init-groups "$@"
fi
exec "$@"
