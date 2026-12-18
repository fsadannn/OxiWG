#!/bin/sh
# Subsets the bundled fonts to what the UI needs: Latin-1 and Latin Extended-A (so names in
# most European languages render), general punctuation, arrows, a few math and currency
# signs and geometric shapes. Hinting and OpenType features are kept.
#
# Usage: assets/fonts/subset.sh <dir with the upstream .ttf files>
# Needs fonttools (pip install fonttools). Upstream: https://github.com/rsms/inter (Inter 4),
# https://github.com/JetBrains/JetBrainsMono. Both SIL OFL 1.1 without Reserved Font Names,
# so subsets keep the names.
set -eu
src=${1:?directory with the upstream fonts}
out=$(dirname "$0")
U="U+0000-017F,U+0218-021B,U+02C6-02DD,U+0300-0308,U+2000-206F,U+20AC,U+2122,U+2190-2199,\
U+2212,U+2215,U+221E,U+2248,U+2260-2265,U+25A0-25CF,U+FFFD"
for f in Inter-Regular Inter-Medium Inter-SemiBold Inter-Bold JetBrainsMono-Regular; do
    pyftsubset "$src/$f.ttf" --unicodes="$U" --layout-features='*' --output-file="$out/$f.ttf"
done
