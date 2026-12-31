import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxiwg/main.dart';
import 'package:oxiwg/model.dart';
import 'package:oxiwg/scan.dart';
import 'package:oxiwg/status.dart';

const _scanner = MethodChannel('oxiwg/scanner');

Map<String, Object?> _status(String state, [Map<String, Object?> more = const {}]) => {
  'state': state,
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
  ...more,
};

String _profile({List<String> allowed = const ['0.0.0.0/0', '::/0']}) => jsonEncode({
  'addresses': ['10.8.0.5/32'],
  'routes': allowed,
  'dns': ['10.8.0.1'],
  'searchDomains': <String>[],
  'mtu': 1280,
  'defaultMtu': true,
  'blockOtherFamily': true,
  'allTraffic': allowed.contains('0.0.0.0/0'),
  'peers': [
    {
      'publicKey': 'kT3vAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA9mQ=',
      'endpoint': 'vpn.example.net:51820',
      'allowedIps': allowed,
      'keepalive': 25,
      'hasPresharedKey': true,
    },
  ],
});

/// The Android side, enough of it.
class _Phone {
  _Phone(this.tester) {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(Model.channel, _answer);
    messenger.setMockMethodCallHandler(_scanner, (call) async {
      calls.add('scanner ${call.method}');
      if (call.method != 'start') return null;
      if (cameraDenied) throw PlatformException(code: 'denied');
      return {'texture': 1, 'width': 720, 'height': 1280, 'turns': 1};
    });
    tester.view.physicalSize = const Size(1236, 2745);
    addTearDown(tester.view.reset);
  }

  final WidgetTester tester;
  final calls = <String>[];
  Map<String, Object?> status = _status('disconnected');
  List<String> tunnels = ['home', 'office'];
  String? selected = 'home';

  /// Its `.conf` can't be read.
  String? broken;
  bool vpnDenied = false;
  Map<String, Object?> settings = {'batteryAllowed': false, 'animations': null};
  bool cameraDenied = false;

  Future<Object?> _answer(MethodCall call) async {
    switch (call.method) {
      case 'status':
        return {'tunnel': selected, ...status};
      case 'settings':
        return settings;
      case 'tunnels':
        return [
          for (final name in tunnels)
            {
              'name': name,
              'profile': name == broken ? null : _profile(),
              'problem': name == broken ? 'line 4: bad DNS' : null,
            },
        ];
      case 'describe':
        if (!(call.arguments as String).contains('[Interface]')) {
          throw PlatformException(code: 'failed', message: 'line 1: expected `Key = Value`');
        }
        return _profile();
      case 'open':
        return {'name': 'home', 'conf': '[Interface] …'};
    }
    calls.add(call.method);
    switch (call.method) {
      case 'connect':
        if (vpnDenied) throw PlatformException(code: 'denied');
        status = _status('connecting');
      case 'animations':
        settings = {...settings, 'animations': call.arguments};
      case 'batterySettings':
        settings = {...settings, 'batteryAllowed': true};
      case 'disconnect':
        status = _status('disconnected');
      case 'select':
        selected = call.arguments as String;
      case 'save':
        selected = (call.arguments as Map)['name'] as String;
        tunnels = [...tunnels, selected!];
      case 'remove':
        tunnels = tunnels.where((t) => t != call.arguments).toList();
        selected = tunnels.firstOrNull;
    }
    return null;
  }

  Future<void> open() async {
    await tester.pumpWidget(const OxiWgApp());
    await settle();
  }

  /// The timer never stops, so `pumpAndSettle` would wait forever for nothing.
  Future<void> settle() async {
    for (var i = 0; i < 8; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
  }

  Future<void> tap(String text) async {
    await tester.tap(find.text(text));
    await settle();
  }

  Future<void> scan(String text) async {
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      _scanner.name,
      _scanner.codec.encodeMethodCall(MethodCall('scanned', text)),
      null,
    );
    await settle();
  }
}

void main() {
  test('units', () {
    expect(size(999), '999 B');
    expect(size(1500), '1.5 kB');
    expect(size(382e6), '382 MB');
    expect(size(2.5e9), '2.50 GB');
    expect(duration(59), '59 s');
    expect(duration(3725), '1 h 2 min');
  });

  test('the report has the measurement', () {
    final text = report(Status(_status('connected')));
    expect(text, contains('Engine CPU per GB: 5.0 s'));
    expect(text, contains('udp thread: 6.0 s'));
    expect(text, contains('Battery: 90% → 88%'));
  });

  test('what goes through the tunnel', () {
    expect(Profile.parse(_profile()).traffic, 'All traffic');
    expect(Profile.parse(_profile(allowed: ['10.50.0.0/24'])).traffic, 'Only 10.50.0.0/24');
    expect(
      Profile.parse(_profile(allowed: ['10.1.0.0/16', '10.2.0.0/16', '10.3.0.0/16'])).traffic,
      'Only 10.1.0.0/16 and 2 more',
    );
  });

  test('a change of network explains the silence only until the server answers', () {
    Move? move(int age) => Status(
      _status('reconnecting', {
        'handshakeAge': age,
        'move': {'from': 'Wi-Fi', 'to': 'mobile data', 'seconds': 20},
      }),
    ).unansweredMove;
    expect(move(65)?.text, 'You moved from Wi-Fi to mobile data');
    expect(move(5), isNull);
  });

  test('a code that is no tunnel never shows what it says', () {
    expect(notWireGuard('https://example.com', 'x'), contains('web link'));
    expect(notWireGuard('SECRET', 'x'), allOf(contains('something else'), isNot(contains('SECRET'))));
    expect(notWireGuard('[Interface]\nPrivateKey = SECRET', 'line 2: bad'), endsWith('mistake: line 2: bad'));
  });

  testWidgets('connects and disconnects', (tester) async {
    final phone = _Phone(tester);
    await phone.open();
    expect(find.text('Not connected'), findsOneWidget);
    await phone.tap('Connect');
    expect(find.text('Connecting'), findsOneWidget);
    phone.status = _status('connected');
    await tester.pump(const Duration(seconds: 1));
    await phone.settle();
    expect(find.text('Connected'), findsOneWidget);
    expect(find.text('For 1 h 2 min'), findsOneWidget);
    expect(find.text('1 min 5 s ago'), findsOneWidget);
    await phone.tap('Disconnect');
    expect(find.text('Not connected'), findsOneWidget);
    expect(phone.calls, ['connect', 'disconnect']);
  });

  for (final (name, status, title) in [
    ('no internet', _status('connected', {'offline': true}), 'No internet'),
    ('silent server', _status('reconnecting'), 'Reconnecting'),
    ('server that never answered', _status('no_answer', {'handshakeAge': null}), 'Server not answering'),
    ('another VPN', _status('disconnected', {'revoked': true, 'otherVpn': true}), 'Another VPN took over'),
    ('turned off by Android', _status('disconnected', {'revoked': true}), 'Turned off by Android'),
    ('error', _status('disconnected', {'error': 'no route'}), "It couldn't connect"),
  ]) {
    testWidgets('says so: $name', (tester) async {
      final phone = _Phone(tester)..status = status;
      await phone.open();
      expect(find.text(title), findsOneWidget);
    });
  }

  testWidgets('trying now looks like connecting for a while', (tester) async {
    final phone = _Phone(tester)..status = _status('no_answer', {'handshakeAge': null});
    await phone.open();
    expect(find.textContaining('UDP port 51820'), findsOneWidget);
    await phone.tap('Try now');
    expect(phone.calls, ['retry']);
    expect(find.text('Connecting'), findsOneWidget);
  });

  testWidgets('asks again for the VPN permission', (tester) async {
    final phone = _Phone(tester)..vpnDenied = true;
    await phone.open();
    await phone.tap('Connect');
    expect(find.text('Permission needed'), findsOneWidget);
    phone.vpnDenied = false;
    await phone.tap('Ask again');
    expect(find.text('Connecting'), findsOneWidget);
  });

  testWidgets('chooses another tunnel', (tester) async {
    final phone = _Phone(tester);
    await phone.open();
    await phone.tap('home');
    await phone.tap('office');
    expect(phone.calls, ['select']);
    expect(find.text('Not connected'), findsOneWidget);
    expect(find.text('office'), findsOneWidget);
  });

  testWidgets('scans the first tunnel', (tester) async {
    final phone = _Phone(tester)
      ..tunnels = []
      ..selected = null;
    await phone.open();
    expect(find.text('Add your first tunnel'), findsOneWidget);
    await phone.tap('Scan QR code');
    await phone.scan('https://example.com');
    expect(find.text("This isn't a WireGuard code"), findsOneWidget);
    await phone.tap('Scan again');
    await phone.scan('[Interface] …');
    expect(find.text('New tunnel'), findsOneWidget);
    // The camera is off while reviewing.
    expect(phone.calls.last, 'scanner stop');
    await phone.tap('Save tunnel');
    expect(phone.calls, contains('save'));
    expect(find.text('Not connected'), findsOneWidget);
    expect(find.text('Tunnel'), findsOneWidget);
  });

  testWidgets('without the camera there is still the file, with a free name', (tester) async {
    final phone = _Phone(tester)..cameraDenied = true;
    await phone.open();
    await phone.tap('home');
    await phone.tap('Scan QR code');
    expect(find.text("OxiWG can't use the camera"), findsOneWidget);
    await phone.tap('Open .conf file instead');
    expect(find.text('home 2'), findsOneWidget);
    await tester.enterText(find.byType(EditableText), 'office');
    await phone.settle();
    expect(find.text('You already have a tunnel with this name'), findsOneWidget);
    await phone.tap('Save tunnel');
    expect(phone.calls, isNot(contains('save')));
  });

  testWidgets('a tunnel that can not be read does not hide the others', (tester) async {
    final phone = _Phone(tester)..broken = 'home';
    await phone.open();
    await phone.tap('home');
    expect(find.text("Can't be read"), findsOneWidget);
    expect(find.text('All traffic'), findsOneWidget);
    await tester.tap(find.byTooltip('Details of home'));
    await phone.settle();
    expect(find.textContaining('line 4: bad DNS'), findsOneWidget);
  });

  testWidgets('with the kill switch on, nothing goes out directly', (tester) async {
    final phone = _Phone(tester)..status = _status('disconnected', {'lockdown': true});
    await phone.open();
    expect(find.textContaining('kill switch is still on'), findsOneWidget);
    phone.status = _status('connected', {'lockdown': true});
    await tester.tap(find.byTooltip('Settings'));
    await tester.pump(const Duration(seconds: 1));
    await phone.settle();
    expect(find.text('On'), findsOneWidget);
    await phone.tap('Always-on and kill switch');
    expect(find.text('The kill switch is on'), findsOneWidget);
    await phone.tap('Open VPN settings');
    expect(phone.calls, ['vpnSettings']);
  });

  testWidgets('settings: battery and animations', (tester) async {
    final phone = _Phone(tester);
    await phone.open();
    await tester.tap(find.byTooltip('Settings'));
    await phone.settle();
    await phone.tap('Let Android keep the tunnel running');
    expect(phone.calls, ['batterySettings']);
    // Android's question goes over the window.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await phone.settle();
    expect(find.text('Allowed'), findsOneWidget);
    expect(find.text('Reduced'), findsOneWidget);
    await phone.tap('Animations');
    await phone.tap('None');
    expect(phone.settings['animations'], 'none');
    expect(find.text('Nothing moves'), findsOneWidget);
  });

  for (final (choice, atRest, afterChange) in [
    (null, false, true),
    ('reduced', false, true),
    ('full', true, true),
    ('none', false, false),
  ]) {
    testWidgets('what moves with animations: $choice', (tester) async {
      final phone = _Phone(tester)..settings = {'animations': choice};
      await phone.open();
      expect(tester.hasRunningAnimations, atRest);
      phone.status = _status('connected');
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
      expect(tester.hasRunningAnimations, afterChange);
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(tester.hasRunningAnimations, atRest);
    });
  }

  testWidgets('removes a tunnel after asking', (tester) async {
    final phone = _Phone(tester);
    await phone.open();
    await phone.tap('home');
    await tester.tap(find.byTooltip('Details of office'));
    await phone.settle();
    expect(find.text('kT3v…9mQ='), findsOneWidget);
    await phone.tap('Remove tunnel');
    await phone.tap('Cancel');
    expect(phone.calls, isEmpty);
    await phone.tap('Remove tunnel');
    await phone.tap('Remove');
    expect(phone.calls, ['remove']);
    expect(find.text('Tunnels'), findsOneWidget);
    expect(find.text('office'), findsNothing);
  });
}
