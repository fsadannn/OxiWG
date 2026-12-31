import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxiwg/main.dart';
import 'package:oxiwg/status.dart';

const _channel = MethodChannel('oxiwg');

Map<String, Object?> _answer(String state) => {
  'tunnel': 'home',
  'state': state,
  'error': null,
  'phone': 'Example Phone',
  'handshakeAge': 65,
  'measurement': {
    'seconds': 3725,
    'awakeSeconds': 600,
    'cpuMs': 12300,
    'batteryStart': 90,
    'batteryEnd': 88,
    'usedMah': 101.5,
    'charging': false,
    'powerSave': false,
    'rxBytes': 1500000000,
    'txBytes': 500000000,
    'rebuilds': 2,
    'engineMs': {'udp': 6000, 'write': 4000, 'timers': 20},
  },
};

void main() {
  test('units', () {
    expect(size(999), '999 B');
    expect(size(1500), '1.5 kB');
    expect(size(2.5e9), '2.50 GB');
    expect(speed(12500000), '100.0 Mbit/s');
    expect(duration(59), '59 s');
    expect(duration(3725), '1 h 2 min');
  });

  test('the report has the measurement', () {
    final text = report(Status(_answer('connected')));
    expect(text, contains('Engine CPU per GB: 5.0 s'));
    expect(text, contains('udp thread: 6.0 s'));
    expect(text, contains('Battery: 90% → 88%'));
  });

  testWidgets('shows a connected tunnel and disconnects it', (tester) async {
    // Tall enough for the whole list.
    tester.view.physicalSize = const Size(1080, 3600);
    addTearDown(tester.view.reset);
    var state = 'connected';
    final calls = <String>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'status') return _answer(state);
      calls.add(call.method);
      if (call.method == 'disconnect') state = 'disconnected';
      return null;
    });
    await tester.pumpWidget(const TestApp());
    await tester.pump();
    expect(find.text('Connected'), findsOneWidget);
    expect(find.text('1 min 5 s ago'), findsOneWidget);

    await tester.tap(find.text('Disconnect'));
    await tester.pump();
    await tester.pump();
    expect(calls, ['disconnect']);
    expect(find.text('Disconnected'), findsOneWidget);
    expect(find.text('Last connection'), findsOneWidget);
  });
}
