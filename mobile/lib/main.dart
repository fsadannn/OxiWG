import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'status.dart';

/// A bare app to try the engine on a phone. The real screens come later.
void main() => runApp(const TestApp());

const _copper = Color(0xFFD9783F);
const _amber = Color(0xFFF0B145);
const _red = Color(0xFFF06B6B);
const _muted = Color(0xFF9096A6);

class TestApp extends StatelessWidget {
  const TestApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'OxiWG Test',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: _copper,
          primary: _copper,
          surface: const Color(0xFF111216),
          brightness: Brightness.dark,
        ),
      ),
      home: const TestPage(),
    );
  }
}

class TestPage extends StatefulWidget {
  const TestPage({super.key});

  @override
  State<TestPage> createState() => _TestPageState();
}

class _TestPageState extends State<TestPage> with WidgetsBindingObserver {
  static const _channel = MethodChannel('oxiwg');

  Timer? _timer;
  Status _status = Status(const {});
  final _clock = Stopwatch()..start();
  (Duration, int, int)? _last;
  double _down = 0;
  double _up = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _watch(true);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    super.dispose();
  }

  /// Only asks while the window is visible: the measurement must be of the tunnel.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) => _watch(state == AppLifecycleState.resumed);

  void _watch(bool visible) {
    _timer?.cancel();
    _timer = null;
    if (!visible) return;
    _last = null;
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _refresh());
    _refresh();
  }

  Future<void> _refresh() async {
    final answer = await _channel.invokeMapMethod<Object?, Object?>('status');
    if (!mounted || answer == null) return;
    final status = Status(answer);
    final now = _clock.elapsed;
    final (rx, tx) = (status.measurement?.rxBytes ?? 0, status.measurement?.txBytes ?? 0);
    setState(() {
      if (_last case (final then, final oldRx, final oldTx) when rx >= oldRx && now > then) {
        final seconds = (now - then).inMicroseconds / 1e6;
        _down = (rx - oldRx) / seconds;
        _up = (tx - oldTx) / seconds;
      }
      _last = (now, rx, tx);
      _status = status;
    });
  }

  Future<void> _call(String method) async {
    try {
      await _channel.invokeMethod<void>(method);
    } on PlatformException catch (e) {
      _say(e.message ?? e.code);
    }
    await _refresh();
  }

  Future<void> _copyReport() async {
    final log = await _channel.invokeMethod<String>('log') ?? '';
    await Clipboard.setData(ClipboardData(text: report(_status, log)));
    _say('Report copied. It has no keys.');
  }

  void _say(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  @override
  Widget build(BuildContext context) {
    final s = _status;
    final text = Theme.of(context).textTheme;
    final color = switch (s.state) {
      'connected' => _copper,
      'connecting' || 'reconnecting' => _amber,
      'no_answer' => _red,
      _ => _muted,
    };
    final age = s.handshakeAge;
    return Scaffold(
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            Text('OxiWG engine test', style: text.titleMedium?.copyWith(color: _muted)),
            const SizedBox(height: 24),
            Text(s.stateText, style: text.headlineMedium?.copyWith(color: color)),
            Text(s.tunnel ?? 'Import a WireGuard .conf to start', style: text.titleMedium),
            if (s.error case final error?)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(error, style: const TextStyle(color: _red)),
              ),
            const SizedBox(height: 24),
            FilledButton(
              onPressed: s.tunnel == null && !s.active
                  ? null
                  : () => _call(s.active ? 'disconnect' : 'connect'),
              style: FilledButton.styleFrom(minimumSize: const Size.fromHeight(52)),
              child: Text(s.active ? 'Disconnect' : 'Connect'),
            ),
            const SizedBox(height: 8),
            OutlinedButton(
              onPressed: s.active ? null : () => _call('import'),
              style: OutlinedButton.styleFrom(minimumSize: const Size.fromHeight(48)),
              child: const Text('Import .conf'),
            ),
            const SizedBox(height: 24),
            if (s.active) ...[
              _Row('Download', speed(_down)),
              _Row('Upload', speed(_up)),
              _Row('Last handshake', age == null ? 'none yet' : '${duration(age)} ago'),
            ],
            if (s.measurement case final m?) ...[
              const Divider(height: 32),
              Text(s.active ? 'This connection' : 'Last connection', style: text.titleMedium),
              for (final (name, value) in m.rows) _Row(name, value),
              const SizedBox(height: 16),
            ],
            OutlinedButton(
              onPressed: _copyReport,
              style: OutlinedButton.styleFrom(minimumSize: const Size.fromHeight(48)),
              child: const Text('Copy report'),
            ),
            const SizedBox(height: 16),
            Text(s.phone, style: text.bodySmall?.copyWith(color: _muted)),
          ],
        ),
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row(this.name, this.value);

  final String name;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        children: [
          Expanded(
            child: Text(name, style: const TextStyle(color: _muted)),
          ),
          Text(value, style: const TextStyle(fontFeatures: [FontFeature.tabularFigures()])),
        ],
      ),
    );
  }
}
