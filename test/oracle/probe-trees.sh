# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Makes the file trees of the two packages of the probe recipe (test/data/probe),
# the result of its package functions, under $1/probe and $1/probe-extra.
# $2 (optional) is a time stamp for touch, to show that file times do not matter.
T=$1
rm -rf "$T"
mkdir -p "$T/probe/etc" "$T/probe/usr/bin" "$T/probe/usr/share/licenses/probe" \
	"$T/probe/empty" "$T/probe/var/lib/probe" "$T/probe-extra/usr/share/probe-extra"
echo hello > "$T/probe/etc/probe.conf"
printf '#!/bin/sh\necho probe\n' > "$T/probe/usr/bin/probe"
chmod 755 "$T/probe/usr/bin/probe"
ln -s probe "$T/probe/usr/bin/probe2"
echo MIT > "$T/probe/usr/share/licenses/probe/LICENSE"
chmod 4755 "$T/probe/usr/bin/probe"
chmod 700 "$T/probe/var/lib/probe"
echo x > "$T/probe-extra/usr/share/probe-extra/x"
if [ -n "${2:-}" ]; then
	find "$T" -exec touch -h -d "@$2" {} +
fi
