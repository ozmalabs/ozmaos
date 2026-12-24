#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
tmp=$(mktemp -d "$PWD/.stage-test.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
src="$tmp/source binary"
printf '#!/bin/sh\ntouch "%s/ran"\n' "$tmp" > "$src"
export DESTDIR="$tmp/new root"

reject() {
    if sh ./stage.sh "$@" 2>/dev/null; then
        echo "Unexpected success: DESTDIR=${DESTDIR-} args=$*" >&2
        exit 1
    fi
}
reject
reject "$src"
chmod 755 "$src"
reject "$src" extra
reject "$tmp/missing"
reject "$tmp"
test ! -e "$DESTDIR"
(unset DESTDIR; reject "$src")
DESTDIR='' reject "$src"
DESTDIR=relative reject "$src"
DESTDIR="$tmp" reject "$src"
ln -s "$tmp" "$tmp/link"
DESTDIR="$tmp/link" reject "$src"
test ! -e "$tmp/usr"

sh ./stage.sh "$src"
reject "$src"
test ! -e "$tmp/ran"
bin="$DESTDIR/usr/bin/ozma-browser"
entry="$DESTDIR/usr/share/applications/ozma-browser.desktop"
icon="$DESTDIR/usr/share/icons/hicolor/scalable/apps/ozma-browser.svg"
cmp "$src" "$bin"
cmp ozma-browser.desktop "$entry"
cmp ozma-browser.svg "$icon"
test "$(stat -c %a "$bin")" = 755
test "$(stat -c %a "$entry")" = 644
test "$(stat -c %a "$icon")" = 644
test "$(find "$DESTDIR" -type f | wc -l)" -eq 3
desktop-file-validate "$entry"
grep -Fxq 'Name=Ozma Browser' "$entry"
grep -Fxq 'Exec=ozma-browser %u' "$entry"
grep -Fxq 'Icon=ozma-browser' "$entry"
grep -Fxq 'MimeType=x-scheme-handler/http;x-scheme-handler/https;' "$entry"
python3 -c 'import sys, xml.etree.ElementTree as ET; assert ET.parse(sys.argv[1]).getroot().tag == "{http://www.w3.org/2000/svg}svg"' "$icon"
