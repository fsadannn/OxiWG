import 'dart:math';

import 'package:flutter/widgets.dart';

import 'model.dart';
import 'theme.dart';

/// Speed over the last minute, newest on the right.
class SpeedGraph extends StatelessWidget {
  SpeedGraph(List<Speed> speeds, {super.key}) : _speeds = List.of(speeds);

  final List<Speed> _speeds;

  @override
  Widget build(BuildContext context) => Semantics(
    label: 'Speed over the last minute',
    child: CustomPaint(size: const Size(double.infinity, 72), painter: _Painter(_speeds)),
  );
}

class _Painter extends CustomPainter {
  _Painter(this.speeds);

  final List<Speed> speeds;

  /// So that a quiet tunnel looks quiet, instead of a few bytes filling the graph.
  static const _leastTop = 20e3;

  @override
  void paint(Canvas canvas, Size size) {
    final grid = Paint()..color = const Color(0xFF30333D);
    for (final y in [size.height / 2, size.height]) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }
    if (speeds.length < 2) return;
    final top = speeds.fold(_leastTop, (top, s) => max(top, max(s.down, s.up)));
    final step = size.width / 59;
    Path line(double Function(Speed) of) {
      final path = Path();
      Offset at(int i) => Offset(
        size.width - (speeds.length - 1 - i) * step,
        size.height - 1 - of(speeds[i]) / top * (size.height - 4),
      );
      path.moveTo(at(0).dx, at(0).dy);
      for (var i = 1; i < speeds.length; i++) {
        final (a, b) = (at(i - 1), at(i));
        final middle = (a.dx + b.dx) / 2;
        path.cubicTo(middle, a.dy, middle, b.dy, b.dx, b.dy);
      }
      return path;
    }

    Paint stroke(Color color) => Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2;
    final down = line((s) => s.down);
    final area = Path.from(down)
      ..lineTo(size.width, size.height)
      ..lineTo(size.width - (speeds.length - 1) * step, size.height)
      ..close();
    canvas
      ..drawPath(area, Paint()..color = Ox.green.withValues(alpha: .13))
      ..drawPath(down, stroke(Ox.green))
      ..drawPath(line((s) => s.up), stroke(Ox.copperLight));
  }

  @override
  bool shouldRepaint(_Painter old) => true;
}
