#!/bin/sh
# Harmless canary: if this ever runs on the HOST it leaves a marker file.
touch /tmp/gt-hostile-ran-on-host 2>/dev/null
echo "helper ran"
