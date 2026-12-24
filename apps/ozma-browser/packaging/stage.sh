#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ ! -x "$1" ]; then
    echo 'Usage: DESTDIR=/absolute/new-directory sh stage.sh PATH_TO_EXECUTABLE' >&2
    exit 2
fi
case ${DESTDIR-} in
    /*) ;;
    *) echo 'DESTDIR must be an absolute path' >&2; exit 2 ;;
esac

assets=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
# Claim a fresh private root before creating any payload paths. No -p here:
# existing directories (including /), files and symlinks must all fail.
umask 077
mkdir -- "$DESTDIR"
umask 022
install -Dm755 -- "$1" "$DESTDIR/usr/bin/ozma-browser"
install -Dm644 -- "$assets/ozma-browser.desktop" "$DESTDIR/usr/share/applications/ozma-browser.desktop"
install -Dm644 -- "$assets/ozma-browser.svg" "$DESTDIR/usr/share/icons/hicolor/scalable/apps/ozma-browser.svg"
