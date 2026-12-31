import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'add.dart';
import 'art.dart';
import 'model.dart';
import 'theme.dart';
import 'widgets.dart';

/// The camera's picture: `QrScanner.kt`.
class _Camera {
  _Camera(Map<String, Object?> m)
    : texture = m['texture'] as int,
      width = (m['width'] as int).toDouble(),
      height = (m['height'] as int).toDouble(),
      turns = m['turns'] as int;

  final int texture;

  /// As it has to look.
  final double width;
  final double height;

  /// Quarter turns the texture needs for that.
  final int turns;
}

enum _Problem { notWireGuard, noPermission, noCamera }

/// Reads a tunnel from a QR code. Android decodes it on the phone, without Google's services.
class ScanPage extends StatefulWidget {
  const ScanPage(this.model, {super.key});

  final Model model;

  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> {
  static const _channel = MethodChannel('oxiwg/scanner');

  late final AppLifecycleListener _lifecycle;
  _Camera? _camera;
  _Problem? _problem;
  String _why = '';

  /// Another page is on top.
  bool _covered = false;

  @override
  void initState() {
    super.initState();
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'scanned') unawaited(_scanned(call.arguments as String));
    });
    // Also covers coming back from giving the permission in Android's settings.
    _lifecycle = AppLifecycleListener(onShow: _start, onHide: _stop);
    _start();
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _channel
      ..setMethodCallHandler(null)
      ..invokeMethod<void>('stop');
    super.dispose();
  }

  Future<void> _start() async {
    if (_covered) return;
    setState(() => _problem = null);
    try {
      final camera = await _channel.invokeMapMethod<String, Object?>('start');
      if (mounted && camera != null) setState(() => _camera = _Camera(camera));
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _problem = e.code == 'denied' ? _Problem.noPermission : _Problem.noCamera;
        _why = e.message ?? e.code;
      });
    }
  }

  Future<void> _stop() async {
    setState(() => _camera = null);
    await _channel.invokeMethod<void>('stop');
  }

  /// Runs something that covers the page, with the camera off meanwhile.
  Future<void> _leave(Future<void> Function() action) async {
    if (_covered) return;
    _covered = true;
    await _stop();
    await action();
    _covered = false;
    if (mounted) await _start();
  }

  /// The scanner waits after each code until it is started again.
  Future<void> _scanned(String text) async {
    try {
      final profile = await widget.model.describe(text);
      await _leave(() => review(context, widget.model, name: 'Tunnel', conf: text, profile: profile));
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _problem = _Problem.notWireGuard;
        _why = notWireGuard(text, e.message ?? e.code);
      });
    }
  }

  @override
  Widget build(BuildContext context) => Screen(
    bar: const TitleBar('Scan QR code'),
    content: (height) => Column(
      spacing: 16,
      children: [
        const SizedBox(),
        _finder((height * .62).clamp(260, 440)),
        ...switch (_problem) {
          null => const [
            Text(
              'Point the camera at the code your server shows',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 16, height: 1.45),
            ),
            Text(
              'The code holds your private key. It is read on this phone and never leaves it.',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 14, height: 1.45, color: Ox.muted),
            ),
          ],
          _Problem.notWireGuard => [Note("This isn't a WireGuard code", _why, color: Ox.red)],
          _Problem.noPermission => const [
            Note(
              "OxiWG can't use the camera",
              "Allow it in Android's settings, under Permissions. It is only used on this page.",
              glyph: Glyph.lock,
            ),
          ],
          _Problem.noCamera => [Note("The camera didn't open", _why, color: Ox.red)],
        },
      ],
    ),
    buttons: [
      if (_problem == _Problem.noPermission)
        WideButton("Open Android's settings", onPressed: () => _channel.invokeMethod<void>('settings'))
      else if (_problem != null)
        WideButton('Scan again', glyph: Glyph.qr, onPressed: _start),
      WideButton(
        'Open .conf file instead',
        glyph: Glyph.file,
        look: ButtonLook.secondary,
        onPressed: () => _leave(() => openConf(context, widget.model)),
      ),
    ],
  );

  Widget _finder(double height) => ClipRRect(
    borderRadius: BorderRadius.circular(26),
    child: SizedBox(
      height: height,
      width: double.infinity,
      child: Stack(
        fit: StackFit.expand,
        children: [
          const ColoredBox(color: Color(0xFF24221F)),
          if (_camera case final c?)
            FittedBox(
              fit: BoxFit.cover,
              child: SizedBox(
                width: c.width,
                height: c.height,
                child: RotatedBox(
                  quarterTurns: c.turns,
                  child: Texture(textureId: c.texture),
                ),
              ),
            ),
          Center(
            child: CustomPaint(
              size: Size.square(height * .61),
              painter: _Corners(_problem == null ? Ox.copperLight : const Color(0xFFF06B6B)),
            ),
          ),
        ],
      ),
    ),
  );
}

/// Why [text] isn't a tunnel, for whoever scanned the wrong code. Never shows what it says:
/// a damaged tunnel would still have its key there.
String notWireGuard(String text, String error) {
  if (RegExp('^https?://', caseSensitive: false).hasMatch(text)) {
    return "It holds a web link. Look for the code made from your tunnel's .conf file.";
  }
  if (!text.toLowerCase().contains('[interface]')) {
    return "It holds something else. Look for the code made from your tunnel's .conf file.";
  }
  return 'It looks like a tunnel, but it has a mistake: $error';
}

class _Corners extends CustomPainter {
  const _Corners(this.color);

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 5
      ..strokeCap = StrokeCap.round;
    const radius = 22.0;
    const arm = 47.0;
    final corner = Path()
      ..moveTo(0, arm)
      ..lineTo(0, radius)
      ..arcToPoint(const Offset(radius, 0), radius: const Radius.circular(radius))
      ..lineTo(arm, 0);
    for (final (x, y) in [(1.0, 1.0), (-1.0, 1.0), (-1.0, -1.0), (1.0, -1.0)]) {
      canvas
        ..save()
        ..translate(x > 0 ? 3 : size.width - 3, y > 0 ? 3 : size.height - 3)
        ..scale(x, y)
        ..drawPath(corner, paint)
        ..restore();
    }
  }

  @override
  bool shouldRepaint(_Corners old) => old.color != color;
}
