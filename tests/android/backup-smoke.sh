#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run from a writable test directory on Android with an absolute path to libfwprep.so.
set -eu
tool=$1
case "$tool" in /*) ;; *) exit 2 ;; esac
scratch=$(mktemp -d ./idroid-test.XXXXXXXX)
cd "$scratch"
mkdir -p root/private/var/mobile/Library root/private/var/containers/Bundle/Application
data=root/private/var
echo hello > "$data/mobile/Library/settings"
dd if=/dev/urandom of="$data/containers/Bundle/Application/app" bs=65536 count=35
chmod 700 "$data/containers/Bundle/Application/app"
ln "$data/mobile/Library/settings" "$data/mobile/Library/hard" || echo "Hard links unavailable"
ln -s /private/var/mobile "$data/mobile/alias"
echo test-only | "$tool" backup save-data example unused > data.idroid
# Verification works before setup and must not touch a staged restore or the running system.
mkdir check check/backup.stage
echo keep > check/backup.stage/sentinel
(
    cd check
    report=$( (echo test-only; cat ../data.idroid) | "$tool" backup verify example )
    case "$report" in "data "[0-9]*) ;; *) exit 1 ;; esac
    if (echo incorrect; cat ../data.idroid) | "$tool" backup verify example; then exit 1; fi
    test ! -e root
    test "$(cat backup.stage/sentinel)" = keep
)
(echo test-only; cat data.idroid) | "$tool" backup restore-data example unused
cmp "$data/containers/Bundle/Application/app" backup.stage/containers/Bundle/Application/app
test -x backup.stage/containers/Bundle/Application/app
test "$(readlink backup.stage/mobile/alias)" = /private/var/mobile
if test -f "$data/mobile/Library/hard"; then
    cmp backup.stage/mobile/Library/hard backup.stage/mobile/Library/settings
fi
echo changed > backup.stage/mobile/Library/settings
test "$(cat "$data/mobile/Library/settings")" = hello
if (echo incorrect; cat data.idroid) | "$tool" backup restore-data example unused; then exit 1; fi
test ! -e backup.stage
"$tool" backup clone example unused
cmp "$data/mobile/Library/settings" backup.stage/mobile/Library/settings
echo 'Android backup smoke test passed'
