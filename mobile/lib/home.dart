import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'add.dart';
import 'art.dart';
import 'graph.dart';
import 'model.dart';
import 'settings.dart';
import 'status.dart';
import 'theme.dart';
import 'tunnels.dart';
import 'widgets.dart';

class HomePage extends StatefulWidget {
  const HomePage(this.model, {super.key});

  final Model model;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  /// The user said no to Android's question about the VPN.
  bool _denied = false;

  /// "Try now" has a while to work before the page says again that nobody answers.
  final _retry = Stopwatch();
  static const _retryTime = Duration(seconds: 8);

  Model get _model => widget.model;

  Future<void> _try(Future<void> Function() action) async {
    try {
      await action();
    } on PlatformException catch (e) {
      if (mounted) say(context, e.message ?? e.code);
    }
  }

  void _connect() => _try(() async {
    final allowed = await _model.connect();
    if (mounted) setState(() => _denied = !allowed);
  });

  void _disconnect() => _try(_model.disconnect);

  void _tryNow() {
    _retry
      ..reset()
      ..start();
    _try(_model.retry);
  }

  void _open(Widget page) {
    setState(() => _denied = false);
    Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => page));
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: _model,
    builder: (context, _) {
      if (!_model.ready) return Screen(bar: _bar(), content: (_) => const SizedBox());
      if (_model.tunnels.isEmpty) return _empty();
      final view = _view();
      return Screen(
        bar: _bar(),
        content: (height) {
          // Small phones: what there is to read comes before the shield.
          final shield = view.big ? (height - 220).clamp(120.0, 330.0) : (height - 400).clamp(120.0, 250.0);
          return Column(
            spacing: 14,
            children: [
              _Hero(view.shield, view.title, view.color, view.subtitle, height: shield),
              _tunnel(),
              ...view.details,
            ],
          );
        },
        buttons: view.buttons,
      );
    },
  );

  Widget _bar() => Row(
    spacing: 10,
    children: [
      const Shield(ShieldState.on, height: 32, rings: false),
      const Expanded(
        child: Text('OxiWG', maxLines: 1, style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700)),
      ),
      SquareButton(Glyph.sliders, label: 'Settings', onPressed: () => _open(SettingsPage(_model))),
    ],
  );

  Widget _empty() => Screen(
    bar: _bar(),
    content: (height) => SizedBox(
      height: height < 400 ? null : height,
      child: const Center(
        child: _Hero(
          ShieldState.off,
          'Add your first tunnel',
          Ox.text,
          'Your WireGuard server gives you a QR code or a .conf file. Either one works.',
          height: 270,
        ),
      ),
    ),
    buttons: addButtons(context, _model),
  );

  Widget _tunnel() {
    final tunnel = _model.current;
    return Touch(
      onTap: () => _open(TunnelsPage(_model)),
      decoration: cardDecoration,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13),
        child: Row(
          spacing: 12,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 3,
                children: [
                  Text(
                    tunnel?.name ?? _model.status.tunnel ?? 'Choose a tunnel',
                    style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
                  ),
                  if (tunnel?.profile case final profile?)
                    Text(profile.server, style: Ox.mono.copyWith(fontSize: 13, color: Ox.muted)),
                ],
              ),
            ),
            const GlyphIcon(Glyph.upDown, color: Ox.muted),
          ],
        ),
      ),
    );
  }

  _View _view() {
    final s = _model.status;
    final disconnect = WideButton(
      'Disconnect',
      glyph: Glyph.power,
      look: ButtonLook.danger,
      onPressed: _disconnect,
    );
    final retrying = _retry.isRunning && _retry.elapsed < _retryTime;
    switch (s.state) {
      case _ when s.active && s.offline:
        return _View(
          ShieldState.waiting,
          'No internet',
          Ox.amber,
          'This phone has no connection right now',
          details: const [
            Note(
              'Traffic is on hold',
              'The tunnel connects by itself as soon as there is a network.',
              glyph: Glyph.refresh,
            ),
          ],
          buttons: [disconnect],
        );
      case 'connected':
        return _View(
          ShieldState.on,
          'Connected',
          Ox.green,
          'For ${duration(s.measurement?.seconds ?? 0)}',
          details: [
            _Traffic(_model),
            _Line('Last handshake', _ago(s.handshakeAge), glyph: Glyph.clock),
          ],
          buttons: [disconnect],
        );
      case 'connecting' || 'no_answer' when s.state == 'connecting' || retrying:
        return _View(
          ShieldState.waiting,
          'Connecting',
          Ox.amber,
          'Waiting for the server to answer',
          big: true,
          buttons: [WideButton('Cancel', look: ButtonLook.secondary, onPressed: _disconnect)],
        );
      case 'reconnecting':
        return _View(
          ShieldState.waiting,
          'Reconnecting',
          Ox.amber,
          s.unansweredMove?.text ?? 'The server stopped answering',
          details: const [
            Note(
              'Traffic is on hold',
              'It continues through the tunnel as soon as the server answers.',
              glyph: Glyph.refresh,
            ),
          ],
          buttons: [disconnect],
        );
      case 'no_answer':
        final port = _model.current?.profile?.server.split(':').last;
        return _View(
          ShieldState.failing,
          'Server not answering',
          Ox.red,
          'No handshake for ${duration(s.handshakeAge ?? s.measurement?.seconds ?? 0)}. Still trying.',
          details: [
            Note(
              'What to check',
              'Is the server on? Does this network allow UDP port $port? '
                  'Try mobile data instead of Wi-Fi, or the other way around.',
              color: Ox.red,
            ),
            Text(
              'Traffic for this tunnel stays on hold until ${s.lockdown ? 'the server answers' : 'you disconnect'}.',
              style: const TextStyle(fontSize: 14, height: 1.45, color: Ox.muted),
            ),
          ],
          buttons: [
            WideButton('Try now', glyph: Glyph.refresh, onPressed: _tryNow),
            disconnect,
          ],
        );
    }
    final direct = s.lockdown
        ? 'If the kill switch is still on, nothing gets out until you connect'
        : 'Your traffic goes out directly';
    if (_denied) {
      return _View(
        ShieldState.off,
        'Permission needed',
        Ox.text,
        "Android didn't let OxiWG create the tunnel",
        details: const [
          Note(
            'Tap OK when Android asks',
            'It asks once, the first time you connect. Without it no VPN app can work.',
            glyph: Glyph.lock,
          ),
        ],
        buttons: [WideButton('Ask again', onPressed: _connect)],
      );
    }
    if (s.revoked) {
      return _View(
        ShieldState.off,
        s.otherVpn ? 'Another VPN took over' : 'Turned off by Android',
        Ox.text,
        s.otherVpn ? 'Android turned this tunnel off' : direct,
        details: [
          s.otherVpn
              ? const Note(
                  'Only one VPN at a time',
                  'Another app connected its own VPN. Connecting here turns that one off.',
                )
              : const Note(
                  'What happened',
                  "The VPN was disconnected in Android's settings, or another VPN app took its place.",
                ),
        ],
        buttons: [WideButton('Connect again', glyph: Glyph.power, onPressed: _connect)],
      );
    }
    final last = _model.current?.lastConnected;
    return _View(
      ShieldState.off,
      'Not connected',
      Ox.text,
      direct,
      big: s.error == null,
      details: [
        if (s.error case final error?) Note("It couldn't connect", error, color: Ox.red),
        if (last != null) _Line('Last connected', _when(context, last)),
      ],
      buttons: [
        WideButton('Connect', glyph: Glyph.power, onPressed: _model.current == null ? null : _connect),
      ],
    );
  }
}

String _ago(int? seconds) => seconds == null ? 'None yet' : '${duration(seconds)} ago';

String _when(BuildContext context, DateTime time) {
  final now = DateTime.now();
  // Not a difference in hours: days don't always have 24.
  bool sameDay(DateTime day) => time.year == day.year && time.month == day.month && time.day == day.day;
  final locale = MaterialLocalizations.of(context);
  final day = sameDay(now)
      ? 'Today'
      : sameDay(DateTime(now.year, now.month, now.day - 1))
      ? 'Yesterday'
      : locale.formatShortDate(time);
  final hour = locale.formatTimeOfDay(
    TimeOfDay.fromDateTime(time),
    alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
  );
  return '$day, $hour';
}

/// What the page says in one state.
class _View {
  const _View(
    this.shield,
    this.title,
    this.color,
    this.subtitle, {
    this.big = false,
    this.details = const [],
    required this.buttons,
  });

  final ShieldState shield;
  final String title;
  final Color color;
  final String subtitle;

  /// A bigger shield, when there is little else to show.
  final bool big;
  final List<Widget> details;
  final List<Widget> buttons;
}

class _Hero extends StatelessWidget {
  const _Hero(this.shield, this.title, this.color, this.subtitle, {required this.height});

  final ShieldState shield;
  final String title;
  final Color color;
  final String subtitle;
  final double height;

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    spacing: 4,
    children: [
      LiveShield(shield, height: height),
      Semantics(
        header: true,
        liveRegion: true,
        child: Text(
          title,
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 27, fontWeight: FontWeight.w700, color: color),
        ),
      ),
      ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 320),
        child: Text(
          subtitle,
          textAlign: TextAlign.center,
          style: const TextStyle(fontSize: 15, height: 1.4, color: Ox.muted),
        ),
      ),
    ],
  );
}

class _Line extends StatelessWidget {
  const _Line(this.name, this.value, {this.glyph});

  final String name;
  final String value;
  final Glyph? glyph;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(horizontal: 4),
    child: Row(
      spacing: 8,
      children: [
        if (glyph case final glyph?) GlyphIcon(glyph, size: 18, color: Ox.muted),
        Expanded(
          child: Text(name, style: const TextStyle(fontSize: 14, color: Ox.muted)),
        ),
        Text(value, style: TextStyle(fontSize: 14, color: glyph == null ? Ox.muted : Ox.text)),
      ],
    ),
  );
}

class _Traffic extends StatelessWidget {
  const _Traffic(this.model);

  final Model model;

  @override
  Widget build(BuildContext context) {
    final m = model.status.measurement;
    final now = model.speeds.lastOrNull ?? (down: 0.0, up: 0.0);
    return Container(
      decoration: cardDecoration,
      padding: const EdgeInsets.fromLTRB(16, 15, 16, 14),
      child: Column(
        spacing: 12,
        children: [
          Row(
            spacing: 16,
            children: [
              _side(Glyph.down, Ox.green, 'Download', m?.rxBytes ?? 0, now.down),
              _side(Glyph.up, Ox.copperLight, 'Upload', m?.txBytes ?? 0, now.up),
            ],
          ),
          SpeedGraph(model.speeds),
        ],
      ),
    );
  }

  Widget _side(Glyph glyph, Color color, String name, int total, double speed) => Expanded(
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 3,
      children: [
        Row(
          spacing: 6,
          children: [
            GlyphIcon(glyph, size: 16, color: color, width: 2.2),
            Text(name, style: const TextStyle(fontSize: 13, color: Ox.muted)),
          ],
        ),
        Text(size(total), style: const TextStyle(fontSize: 23, fontWeight: FontWeight.w700)),
        Text('${size(speed)}/s', style: Ox.mono.copyWith(fontSize: 13, color: Ox.muted)),
      ],
    ),
  );
}
