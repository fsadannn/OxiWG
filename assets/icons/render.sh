#!/bin/sh
# Renders the SVGs into the files the apps embed or packaging needs.
# Needs rsvg-convert (librsvg) and ImageMagick. Run from this directory after editing an SVG.
set -eu
mkdir -p png rgba
# App icon: PNGs for packaging and a multi-size .ico for the Windows executable.
for s in 16 24 32 48 64 128 256 512 1024; do rsvg-convert -w $s -h $s oxiwg.svg -o png/oxiwg-$s.png; done
convert png/oxiwg-16.png png/oxiwg-24.png png/oxiwg-32.png png/oxiwg-48.png png/oxiwg-64.png png/oxiwg-256.png oxiwg.ico
# Window icon, raw RGBA.
rsvg-convert -w 64 -h 64 oxiwg.svg | convert png:- -depth 8 rgba:rgba/oxiwg-64.rgba
# Tray: 16 px without the wave, 24/32/48 px with it, raw RGBA so the app needs no image decoder.
for st in disconnected connecting connected; do
  rsvg-convert -w 16 -h 16 tray-$st-16.svg | convert png:- -depth 8 rgba:rgba/tray-$st-16.rgba
  for s in 24 32 48; do
    rsvg-convert -w $s -h $s tray-$st.svg | convert png:- -depth 8 rgba:rgba/tray-$st-$s.rgba
  done
done
for s in 22 44; do rsvg-convert -w $s -h $s tray-template.svg -o png/tray-template-$s.png; done
