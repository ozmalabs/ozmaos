#!/bin/sh
set -eu
: "${SQLITE_AMALGAMATION:?set SQLITE_AMALGAMATION to trusted sqlite3.c}"
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
dest="$root/target/release"
mkdir -p "$dest"
tmp=$(mktemp "$dest/.ozma-backup.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cc -static -DSQLITE_OMIT_LOAD_EXTENSION -I "$(dirname "$SQLITE_AMALGAMATION")" \
    "$root/sdk/ozma-backup.c" "$SQLITE_AMALGAMATION" -pthread -lm -o "$tmp"
chmod 755 "$tmp"
mv "$tmp" "$dest/ozma-backup"
