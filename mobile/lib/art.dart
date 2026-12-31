import 'package:flutter/widgets.dart';
import 'package:flutter_svg/flutter_svg.dart';

/// The app's icons: 24 by 24, drawn with a line.
enum Glyph {
  sliders(
    '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  ),
  down('<path d="M12 4v15M6 13l6 6 6-6"/>'),
  up('<path d="M12 20V5M6 11l6-6 6 6"/>'),
  clock('<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>'),
  file(
    '<path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z"/>'
    '<path d="M14 3.5v5h5M8.5 13h7M8.5 16.5h5"/>',
  ),
  power('<path d="M12 3.5v8"/><path d="M7.2 6.6a7.5 7.5 0 1 0 9.6 0"/>'),
  trash('<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 12.5h9l1-12.5M10 11v5M14 11v5"/>'),
  refresh('<path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4h-4"/>'),
  alert('<path d="M12 4 21 19.5H3z"/><path d="M12 10v4.5M12 17v.2"/>'),
  edit('<path d="M4.5 19.5h4l10-10-4-4-10 10zM13 7l4 4"/>'),
  back('<path d="M19 12H5M11 6l-6 6 6 6"/>'),
  right('<path d="m9 6 6 6-6 6"/>'),
  upDown('<path d="m8 9.5 4-4 4 4M8 14.5l4 4 4-4"/>'),
  qr(
    '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/>'
    '<rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2.5v2.5M20 14v6h-6"/>',
  ),
  check('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
  lock('<rect x="5" y="10.5" width="14" height="9.5" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>');

  const Glyph(this.paths);

  final String paths;
}

class GlyphIcon extends StatelessWidget {
  const GlyphIcon(this.glyph, {super.key, this.size = 22, required this.color, this.width = 1.8});

  final Glyph glyph;
  final double size;
  final Color color;
  final double width;

  @override
  Widget build(BuildContext context) => SvgPicture.string(
    '<svg viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="$width" '
    'stroke-linecap="round" stroke-linejoin="round">${glyph.paths}</svg>',
    width: size,
    height: size,
    colorFilter: ColorFilter.mode(color, BlendMode.srcIn),
    excludeFromSemantics: true,
  );
}

enum ShieldState {
  off('#4d5260', '#292c35', '#b4bac8', '#6d7383', '#eceef3', '#b5bac7', '#4a4f5d'),
  waiting('#b9771a', '#6a3d08', '#ffe7bd', '#e0a040', '#fff4e0', '#ffd691', '#f0b145'),
  on('#9a4424', '#5f2410', '#ffd6bf', '#e59a74', '#ffe3d3', '#f4b496', '#3dd68c'),
  failing('#4d5260', '#292c35', '#b4bac8', '#6d7383', '#eceef3', '#b5bac7', '#f06b6b');

  const ShieldState(
    this.bodyTop,
    this.bodyBottom,
    this.rimTop,
    this.rimBottom,
    this.lettersTop,
    this.lettersBottom,
    this.rings,
  );

  final String bodyTop, bodyBottom, rimTop, rimBottom, lettersTop, lettersBottom, rings;
}

/// OxiWG's shield, with rings around it that tell the state apart.
class Shield extends StatelessWidget {
  const Shield(this.state, {super.key, required this.height, this.rings = true});

  final ShieldState state;
  final double height;
  final bool rings;

  @override
  Widget build(BuildContext context) => SvgPicture.string(
    _svg(state, rings),
    height: height,
    width: height * (rings ? 572 / 706 : 352 / 434),
    excludeFromSemantics: true,
  );

  static const _outline = 'M256 52 L420 96 L420 250 C420 356 348 422 256 462 C164 422 92 356 92 250 L92 96 Z';
  static const _inner =
      'M256 74 L400 113 L400 250 C400 343 338 401 256 438 C174 401 112 343 112 250 L112 113 Z';

  static String _svg(ShieldState s, bool rings) {
    String gradient(String id, String top, String bottom) =>
        '<linearGradient id="$id" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="$top"/><stop offset="1" stop-color="$bottom"/></linearGradient>';
    String ring(double scale, double opacity) =>
        '<path d="$_outline" transform="translate(256 256) scale($scale) translate(-256 -256)" '
        'stroke="${s.rings}" stroke-opacity="${s == ShieldState.off ? opacity * .7 : opacity}" '
        'stroke-width="${5 / scale}" stroke-linecap="round" stroke-linejoin="round" fill="none"'
        '${s == ShieldState.waiting ? ' stroke-dasharray="26 20"' : ''}/>';
    // Flat without a tunnel, a wave with one.
    final flat = s == ShieldState.off || s == ShieldState.failing;
    final wave = flat ? 'M170 348 H344' : 'M168 352 C204 322 236 322 262 340 C288 358 318 360 346 334';
    return '<svg viewBox="${rings ? '-30 -98 572 706' : '80 40 352 434'}"><defs>'
        '${gradient('b', s.bodyTop, s.bodyBottom)}${gradient('r', s.rimTop, s.rimBottom)}'
        '<linearGradient id="g" gradientUnits="userSpaceOnUse" x1="0" y1="170" x2="0" y2="302">'
        '<stop offset="0" stop-color="${s.lettersTop}"/><stop offset="1" stop-color="${s.lettersBottom}"/>'
        '</linearGradient></defs>'
        '${rings ? ring(1.22, .75) + ring(1.44, .4) + ring(1.68, .18) : ''}'
        '<path d="$_outline" fill="url(#b)" stroke="url(#r)" stroke-width="7" stroke-linejoin="round"/>'
        '<path d="$_inner" fill="none" stroke="#000" stroke-opacity=".22" stroke-width="5"/>'
        '<g fill="none" stroke="url(#g)" stroke-width="22" stroke-linecap="round">'
        '<ellipse cx="204" cy="236" rx="56" ry="66"/><path d="M298 214 L362 288 M362 214 L298 288"/></g>'
        '<path d="$wave" fill="none" stroke="#d3cdc8" stroke-width="8" stroke-linecap="round"/></svg>';
  }
}
