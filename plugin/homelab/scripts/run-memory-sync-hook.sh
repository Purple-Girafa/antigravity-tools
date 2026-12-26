#!/bin/sh
set -eu
DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$DIR/memory_sync_hook.py"
