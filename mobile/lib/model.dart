import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'motion.dart';
import 'status.dart';

/// Bytes per second.
typedef Speed = ({double down, double up});

/// Everything the pages show, and what they can ask of the Android side.
class Model extends ChangeNotifier {
  static const channel = MethodChannel('oxiwg');
  static const _graphSeconds = 60;

  Status status = Status(const {});
  List<Tunnel> tunnels = const [];

  /// Whether the tunnels were read: until then, none doesn't mean there are none.
  bool ready = false;

  Animations animations = Animations.reduced;

  /// Android leaves the app alone when it saves battery.
  bool batteryAllowed = false;

  /// The last minute, one a second.
  final List<Speed> speeds = [];

  Timer? _timer;
  final _clock = Stopwatch()..start();
  (Duration, int, int)? _last;

  Tunnel? get current => tunnels.where((t) => t.name == status.tunnel).firstOrNull;

  /// Only asks while the window is visible: with it closed, the app costs nothing.
  void watch(bool visible) {
    _timer?.cancel();
    _timer = null;
    if (!visible) return;
    _last = null;
    speeds.clear();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => refresh());
    unawaited(reload());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> refresh() async {
    final answer = await channel.invokeMapMethod<Object?, Object?>('status');
    if (answer == null) return;
    final old = status;
    status = Status(answer);
    // Counters start again with each connection.
    if (!status.active || status.tunnel != old.tunnel) {
      _last = null;
      speeds.clear();
    }
    if (status.active) _measure();
    notifyListeners();
    // When it was last connected.
    if (old.active && !status.active) await _loadTunnels();
  }

  void _measure() {
    final now = _clock.elapsed;
    final (rx, tx) = (status.measurement?.rxBytes ?? 0, status.measurement?.txBytes ?? 0);
    if (_last case (final then, final oldRx, final oldTx) when rx >= oldRx && tx >= oldTx && now > then) {
      final seconds = (now - then).inMicroseconds / 1e6;
      speeds.add((down: (rx - oldRx) / seconds, up: (tx - oldTx) / seconds));
      if (speeds.length > _graphSeconds) speeds.removeAt(0);
    }
    _last = (now, rx, tx);
  }

  /// Everything: it can have changed in Android's settings.
  Future<void> reload() async {
    final settings = await channel.invokeMapMethod<Object?, Object?>('settings');
    animations = Animations.values.asNameMap()[settings?['animations']] ?? Animations.reduced;
    batteryAllowed = settings?['batteryAllowed'] as bool? ?? false;
    await _loadTunnels();
    await refresh();
  }

  Future<void> _loadTunnels() async {
    final answer = await channel.invokeListMethod<Map<Object?, Object?>>('tunnels');
    tunnels = [for (final t in answer ?? const <Map<Object?, Object?>>[]) Tunnel.fromMap(t)];
    ready = true;
    notifyListeners();
  }

  // Each throws a PlatformException with a message to show if it can't.

  /// `false` if the user didn't let the app create a VPN.
  Future<bool> connect() async {
    try {
      await channel.invokeMethod<void>('connect');
    } on PlatformException catch (e) {
      if (e.code != 'denied') rethrow;
      return false;
    } finally {
      await refresh();
    }
    return true;
  }

  Future<void> disconnect() => _do('disconnect');

  /// Asks the server again now instead of when it was due.
  Future<void> retry() => _do('retry');

  /// Makes [name] the one to connect to. With another one running, changes over to it.
  Future<void> select(String name) => _do('select', name);

  Future<void> save(String name, String conf) => _do('save', {'name': name, 'conf': conf});

  Future<void> rename(String from, String to) => _do('rename', {'from': from, 'to': to});

  Future<void> remove(String name) => _do('remove', name);

  Future<void> setAnimations(Animations choice) => _do('animations', choice.name);

  Future<void> openVpnSettings() => channel.invokeMethod<void>('vpnSettings');

  /// Asks for the permission, or shows Android's list if the app already has it.
  Future<void> openBatterySettings() => channel.invokeMethod<void>('batterySettings');

  Future<void> _do(String method, [Object? arguments]) async {
    await channel.invokeMethod<void>(method, arguments);
    await reload();
  }

  Future<Profile> describe(String conf) async =>
      Profile.parse((await channel.invokeMethod<String>('describe', conf))!);

  /// A file the user chooses: a name for it and its text. `null` if they didn't choose any.
  Future<({String name, String conf})?> openFile() async {
    final m = await channel.invokeMapMethod<String, String>('open');
    return m == null ? null : (name: m['name']!, conf: m['conf']!);
  }

  Future<void> saveReport() => channel.invokeMethod<void>('report', report(status));

  /// [name], with a number if it is taken.
  String freeName(String name) {
    var free = name;
    for (var n = 2; taken(free); n++) {
      free = '$name $n';
    }
    return free;
  }

  bool taken(String name) => tunnels.any((t) => t.name == name);

  /// What is wrong with [name] for a tunnel, or `null`. The Android side checks it again.
  String? nameProblem(String name, {String? except}) {
    final clean = name.trim();
    if (clean.isEmpty) return 'Give it a name';
    if (clean.startsWith('.') || clean.contains('/')) return "It can't have a / or start with a dot";
    if (clean != except && taken(clean)) return 'You already have a tunnel with this name';
    return null;
  }
}
