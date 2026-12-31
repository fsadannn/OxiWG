import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'add.dart';
import 'art.dart';
import 'model.dart';
import 'status.dart';
import 'theme.dart';
import 'widgets.dart';

/// Chooses the tunnel to use. The arrow of each one opens its details.
class TunnelsPage extends StatelessWidget {
  const TunnelsPage(this.model, {super.key});

  final Model model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) => Screen(
      bar: const TitleBar('Tunnels'),
      content: (_) => Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Column(spacing: 12, children: [for (final t in model.tunnels) _row(context, t)]),
      ),
      buttons: addButtons(context, model),
    ),
  );

  Future<void> _choose(BuildContext context, String name) async {
    try {
      if (name != model.status.tunnel) await model.select(name);
      if (context.mounted) Navigator.of(context).pop();
    } on PlatformException catch (e) {
      if (context.mounted) say(context, e.message ?? e.code);
    }
  }

  Widget _row(BuildContext context, Tunnel tunnel) {
    final chosen = tunnel.name == model.status.tunnel;
    final small = chosen ? const Color(0xFFD3BFB3) : Ox.muted;
    return Semantics(
      selected: chosen,
      child: Touch(
        onTap: () => _choose(context, tunnel.name),
        decoration: BoxDecoration(
          gradient: LinearGradient(
            colors: chosen
                ? const [Color(0xFF4A2A1B), Color(0xFF2B2020)]
                : const [Color(0xFF1C1E24), Color(0xFF1C1E24)],
          ),
          border: Border.all(color: chosen ? const Color(0xFF9A5A35) : Ox.line),
          borderRadius: BorderRadius.circular(18),
        ),
        child: Row(
          children: [
            Expanded(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 14, 0, 14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 3,
                  children: [
                    Text(tunnel.name, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
                    if (tunnel.profile case final profile?) ...[
                      Text(profile.server, style: Ox.mono.copyWith(fontSize: 13, color: small)),
                      Text(profile.traffic, style: TextStyle(fontSize: 13, color: small)),
                    ] else
                      const Text("Can't be read", style: TextStyle(fontSize: 13, color: Ox.red)),
                  ],
                ),
              ),
            ),
            IconButton(
              tooltip: 'Details of ${tunnel.name}',
              constraints: const BoxConstraints(minWidth: 56, minHeight: 56),
              onPressed: () =>
                  Navigator.of(context)
                      .push(MaterialPageRoute<void>(builder: (_) => TunnelPage(model, tunnel.name))),
              icon: const GlyphIcon(Glyph.right, color: Ox.icon),
            ),
          ],
        ),
      ),
    );
  }
}

/// What a tunnel's `.conf` says, except for its secrets. Renames it and removes it.
class TunnelPage extends StatefulWidget {
  const TunnelPage(this.model, this.name, {super.key});

  final Model model;
  final String name;

  @override
  State<TunnelPage> createState() => _TunnelPageState();
}

class _TunnelPageState extends State<TunnelPage> {
  late String _name = widget.name;

  Model get _model => widget.model;

  Future<void> _rename() async {
    final name = await showDialog<String>(context: context, builder: (_) => _RenameDialog(_model, _name));
    if (name == null || name == _name) return;
    await _try(() async {
      await _model.rename(_name, name);
      if (mounted) setState(() => _name = name);
    });
  }

  Future<void> _remove() async {
    final running = _model.status.active && _model.status.tunnel == _name;
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Remove $_name?'),
        content: Text(
          '${running ? 'It disconnects first. ' : ''}'
          'Its keys are deleted from this phone. To use it again you need its QR code or .conf file.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Cancel')),
          TextButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Remove', style: TextStyle(color: Ox.red)),
          ),
        ],
      ),
    );
    if (sure != true) return;
    await _try(() async {
      // Before it is gone from the model.
      final navigator = Navigator.of(context);
      await _model.remove(_name);
      navigator.pop();
      if (_model.tunnels.isEmpty) navigator.popUntil((route) => route.isFirst);
    });
  }

  Future<void> _try(Future<void> Function() action) async {
    try {
      await action();
    } on PlatformException catch (e) {
      if (mounted) say(context, e.message ?? e.code);
    }
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: _model,
    builder: (context, _) {
      final tunnel = _model.tunnels.where((t) => t.name == _name).firstOrNull;
      return Screen(
        bar: TitleBar(
          _name,
          action: SquareButton(Glyph.edit, label: 'Rename', onPressed: _rename),
        ),
        content: (_) => switch (tunnel) {
          null => const SizedBox(),
          Tunnel(:final profile?) => _facts(profile),
          Tunnel(:final problem) => Note(
            "This tunnel can't be read",
            '${problem ?? 'Unknown problem'}. Remove it and add it again from its QR code or .conf file.',
            color: Ox.red,
          ),
        },
        buttons: [
          WideButton('Remove tunnel', glyph: Glyph.trash, look: ButtonLook.danger, onPressed: _remove),
        ],
      );
    },
  );

  Widget _facts(Profile p) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: 12,
    children: [
      const SizedBox(),
      const Heading('This phone'),
      Facts([
        Fact('Address', p.addresses.join('\n')),
        Fact('DNS', p.dns.isEmpty ? 'Not set' : p.dns.join('\n'), mono: p.dns.isNotEmpty),
        Fact('MTU', '${p.mtu}${p.defaultMtu ? ', automatic' : ''}'),
      ]),
      for (final (i, peer) in p.peers.indexed) ...[
        const SizedBox(),
        Heading(p.peers.length == 1 ? 'Server' : 'Server ${i + 1}'),
        Facts([
          Fact('Endpoint', peer.endpoint ?? 'Not set', mono: peer.endpoint != null),
          Fact('Allowed IPs', peer.allowedIps.join(', ')),
          if (peer.keepalive case final seconds? when seconds > 0) Fact('Keepalive', '$seconds s'),
          Fact('Public key', shortKey(peer.publicKey)),
          Fact('Preshared key', peer.hasPresharedKey ? 'Set' : 'Not set', mono: false),
        ]),
      ],
    ],
  );
}

/// Enough of a public key to tell it from another.
String shortKey(String key) => '${key.substring(0, 4)}…${key.substring(key.length - 4)}';

class _RenameDialog extends StatefulWidget {
  const _RenameDialog(this.model, this.name);

  final Model model;
  final String name;

  @override
  State<_RenameDialog> createState() => _RenameDialogState();
}

class _RenameDialogState extends State<_RenameDialog> {
  late final _name = TextEditingController(text: widget.name);

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final problem = widget.model.nameProblem(_name.text, except: widget.name);
    return AlertDialog(
      title: const Text('Rename tunnel'),
      content: NameField(_name, error: problem, autofocus: true, onChanged: () => setState(() {})),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Cancel')),
        TextButton(
          onPressed: problem == null ? () => Navigator.of(context).pop(_name.text.trim()) : null,
          child: const Text('Rename'),
        ),
      ],
    );
  }
}
