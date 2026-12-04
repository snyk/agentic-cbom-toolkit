#!/bin/sh
# Picks the process by MODE. web (default) is the Python service; worker is the static Go binary.
case "${MODE:-web}" in
  web) exec /usr/bin/python3 /gt/py_probe.py ssl,hashlib ;;
  worker) exec /usr/local/bin/goprobe ;;
  *) echo "unknown MODE" >&2; exit 2 ;;
esac
