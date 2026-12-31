/// What the Android side answers to `status`.
class Status {
  Status(Map<Object?, Object?> map)
    : tunnel = map['tunnel'] as String?,
      state = map['state'] as String? ?? 'disconnected',
      error = map['error'] as String?,
      phone = map['phone'] as String? ?? '',
      handshakeAge = map['handshakeAge'] as int?,
      measurement = switch (map['measurement']) {
        final Map<Object?, Object?> m => Measurement(m),
        _ => null,
      };

  /// Name of the imported tunnel.
  final String? tunnel;
  final String state;
  final String? error;
  final String phone;

  /// Seconds since the last handshake.
  final int? handshakeAge;
  final Measurement? measurement;

  bool get active => state != 'disconnected';

  String get stateText => switch (state) {
    'connecting' => 'Connecting…',
    'connected' => 'Connected',
    'reconnecting' => 'Reconnecting…',
    'no_answer' => 'No answer from the server',
    _ => 'Disconnected',
  };
}

/// What this connection, or the last one, cost.
class Measurement {
  Measurement(Map<Object?, Object?> m)
    : seconds = m['seconds'] as int,
      awakeSeconds = m['awakeSeconds'] as int,
      cpuMs = m['cpuMs'] as int,
      batteryStart = m['batteryStart'] as int,
      batteryEnd = m['batteryEnd'] as int,
      usedMah = m['usedMah'] as double?,
      charging = m['charging'] as bool,
      powerSave = m['powerSave'] as bool,
      rxBytes = m['rxBytes'] as int,
      txBytes = m['txBytes'] as int,
      rebuilds = m['rebuilds'] as int,
      engineMs = (m['engineMs'] as Map<Object?, Object?>? ?? const {}).cast<String, int>();

  final int seconds;
  final int awakeSeconds;
  final int cpuMs;
  final int batteryStart;
  final int batteryEnd;
  final double? usedMah;
  final bool charging;
  final bool powerSave;
  final int rxBytes;
  final int txBytes;
  final int rebuilds;

  /// CPU milliseconds of each engine thread. [cpuMs] also has the window's.
  final Map<String, int> engineMs;

  int get engineTotalMs => engineMs.values.fold(0, (sum, ms) => sum + ms);

  /// The engine's CPU seconds per gigabyte; meaningless with little traffic.
  double? get cpuPerGb {
    final bytes = rxBytes + txBytes;
    return bytes < 50e6 ? null : engineTotalMs / 1000 / (bytes / 1e9);
  }

  List<(String, String)> get rows => [
    ('Connected for', duration(seconds)),
    ('Phone awake', duration(awakeSeconds)),
    ('Downloaded', size(rxBytes)),
    ('Uploaded', size(txBytes)),
    ('App CPU time', _seconds(cpuMs)),
    ('Engine CPU time', _seconds(engineTotalMs)),
    for (final MapEntry(:key, :value) in engineMs.entries)
      if (value >= 100) ('  $key thread', _seconds(value)),
    if (cpuPerGb case final c?) ('Engine CPU per GB', '${c.toStringAsFixed(1)} s'),
    ('Battery', '$batteryStart% → $batteryEnd%${charging ? ' (charging)' : ''}'),
    if (usedMah case final mah?) ('Whole phone used', '${mah.toStringAsFixed(1)} mAh'),
    if (powerSave) ('Battery saver', 'on'),
    ('Engine restarts', '$rebuilds'),
  ];
}

String _seconds(int ms) => '${(ms / 1000).toStringAsFixed(1)} s';

String duration(int seconds) {
  final (h, m, s) = (seconds ~/ 3600, seconds ~/ 60 % 60, seconds % 60);
  if (h > 0) return '$h h $m min';
  return m > 0 ? '$m min $s s' : '$s s';
}

String size(num bytes) {
  if (bytes < 1000) return '${bytes.round()} B';
  var value = bytes / 1000;
  for (final unit in ['kB', 'MB']) {
    if (value < 1000) return '${value.toStringAsFixed(1)} $unit';
    value /= 1000;
  }
  return '${value.toStringAsFixed(2)} GB';
}

/// Megabits per second, the unit speed tests use.
String speed(double bytesPerSecond) => '${(bytesPerSecond * 8 / 1e6).toStringAsFixed(1)} Mbit/s';

/// What goes before the log in the file to send back after a test. Has no keys.
String report(Status status) {
  final m = status.measurement;
  return [
    'OxiWG Android engine test',
    status.phone,
    'State: ${status.stateText}${status.error == null ? '' : ' (${status.error})'}',
    if (m != null)
      for (final (name, value) in m.rows) '$name: $value',
    '',
  ].join('\n');
}
