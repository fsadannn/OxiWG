import 'dart:convert';

/// What the Android side answers to `status`.
class Status {
  Status(Map<Object?, Object?> map)
    : tunnel = map['tunnel'] as String?,
      state = map['state'] as String? ?? 'disconnected',
      error = map['error'] as String?,
      revoked = map['revoked'] as bool? ?? false,
      otherVpn = map['otherVpn'] as bool? ?? false,
      lockdown = map['lockdown'] as bool? ?? false,
      offline = map['offline'] as bool? ?? false,
      phone = map['phone'] as String? ?? '',
      handshakeAge = map['handshakeAge'] as int?,
      move = switch (map['move']) {
        final Map<Object?, Object?> m => Move(m),
        _ => null,
      },
      measurement = switch (map['measurement']) {
        final Map<Object?, Object?> m => Measurement(m),
        _ => null,
      };

  /// Name of the running tunnel, or of the chosen one.
  final String? tunnel;
  final String state;

  /// Why it is disconnected, if the user didn't ask for it.
  final String? error;

  /// Android, or another VPN, turned the tunnel off.
  final bool revoked;

  /// Another app has a VPN connected.
  final bool otherVpn;

  /// Android's kill switch is on. Disconnected, whether it was the last time the tunnel was up:
  /// Android doesn't say it then.
  final bool lockdown;

  /// The phone has no network under the tunnel.
  final bool offline;
  final String phone;

  /// Seconds since the last handshake.
  final int? handshakeAge;

  /// The last time the phone changed networks with the tunnel on.
  final Move? move;
  final Measurement? measurement;

  bool get active => state != 'disconnected';

  /// The change of network the server hasn't answered after.
  Move? get unansweredMove {
    final age = handshakeAge;
    return switch (move) {
      final m? when age == null || age > m.seconds => m,
      _ => null,
    };
  }

  String get stateText => switch (state) {
    'connecting' => 'Connecting',
    'connected' => 'Connected',
    'reconnecting' => 'Reconnecting',
    'no_answer' => 'Server not answering',
    _ => 'Not connected',
  };
}

class Move {
  Move(Map<Object?, Object?> m)
    : from = m['from'] as String?,
      to = m['to'] as String?,
      seconds = m['seconds'] as int;

  /// `Wi-Fi`, `mobile data`…
  final String? from;
  final String? to;

  /// How long ago.
  final int seconds;

  String get text => from == null || to == null || from == to
      ? 'You moved to another network'
      : 'You moved from $from to $to';
}

/// A saved tunnel. Its private keys stay on the Android side.
class Tunnel {
  Tunnel(this.name, this.profile, {this.problem, this.lastConnected});

  factory Tunnel.fromMap(Map<Object?, Object?> m) {
    final last = m['lastConnected'] as int?;
    return Tunnel(
      m['name'] as String,
      switch (m['profile']) {
        final String profile => Profile.parse(profile),
        _ => null,
      },
      problem: m['problem'] as String?,
      lastConnected: last == null ? null : DateTime.fromMillisecondsSinceEpoch(last),
    );
  }

  final String name;

  /// `null` if its `.conf` can't be read; [problem] says why.
  final Profile? profile;
  final String? problem;
  final DateTime? lastConnected;
}

/// What a `.conf` says: `Profile` in crates/mobile.
class Profile {
  Profile.parse(String text) : this._(jsonDecode(text) as Map<String, Object?>);

  Profile._(Map<String, Object?> m)
    : addresses = _strings(m['addresses']),
      dns = [..._strings(m['dns']), ..._strings(m['searchDomains'])],
      mtu = m['mtu'] as int,
      defaultMtu = m['defaultMtu'] as bool,
      allTraffic = m['allTraffic'] as bool,
      peers = [for (final p in m['peers'] as List<Object?>) Peer._(p as Map<String, Object?>)];

  final List<String> addresses;
  final List<String> dns;
  final int mtu;
  final bool defaultMtu;
  final bool allTraffic;
  final List<Peer> peers;

  String get server => peers.map((p) => p.endpoint).nonNulls.firstOrNull ?? 'No server address';

  String get traffic {
    if (allTraffic) return 'All traffic';
    final nets = {for (final p in peers) ...p.allowedIps};
    return switch (nets.length) {
      0 => 'Nothing',
      <= 2 => 'Only ${nets.join(', ')}',
      _ => 'Only ${nets.first} and ${nets.length - 1} more',
    };
  }
}

class Peer {
  Peer._(Map<String, Object?> m)
    : publicKey = m['publicKey'] as String,
      endpoint = m['endpoint'] as String?,
      allowedIps = _strings(m['allowedIps']),
      keepalive = m['keepalive'] as int?,
      hasPresharedKey = m['hasPresharedKey'] as bool;

  final String publicKey;
  final String? endpoint;
  final List<String> allowedIps;
  final int? keepalive;
  final bool hasPresharedKey;
}

List<String> _strings(Object? list) => (list as List<Object?>).cast<String>();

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
    if (value < 1000) return '${value.toStringAsFixed(value < 100 ? 1 : 0)} $unit';
    value /= 1000;
  }
  return '${value.toStringAsFixed(2)} GB';
}

/// What goes before the log in the file to send back after a test. Has no keys.
String report(Status status) {
  final m = status.measurement;
  return [
    'OxiWG for Android',
    status.phone,
    'State: ${status.stateText}${status.error == null ? '' : ' (${status.error})'}',
    if (m != null)
      for (final (name, value) in m.rows) '$name: $value',
    '',
  ].join('\n');
}
