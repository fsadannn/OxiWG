import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'art.dart';
import 'model.dart';
import 'scan.dart';
import 'status.dart';
import 'theme.dart';
import 'widgets.dart';

/// The two ways to add a tunnel.
List<Widget> addButtons(BuildContext context, Model model) => [
  WideButton(
    'Scan QR code',
    glyph: Glyph.qr,
    onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => ScanPage(model))),
  ),
  WideButton(
    'Open .conf file',
    glyph: Glyph.file,
    look: ButtonLook.secondary,
    onPressed: () => openConf(context, model),
  ),
];

/// Lets the user choose a file, and goes on to review it.
Future<void> openConf(BuildContext context, Model model) async {
  try {
    final file = await model.openFile();
    if (file == null) return;
    final profile = await model.describe(file.conf);
    if (context.mounted) await review(context, model, name: file.name, conf: file.conf, profile: profile);
  } on PlatformException catch (e) {
    if (context.mounted) say(context, "That file isn't a WireGuard tunnel: ${e.message ?? e.code}");
  }
}

/// Ends when the page closes.
Future<void> review(
  BuildContext context,
  Model model, {
  required String name,
  required String conf,
  required Profile profile,
}) async {
  if (!context.mounted) return;
  final page = ReviewPage(model, name: model.freeName(name), conf: conf, profile: profile);
  await Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => page));
}

/// Shows what a new tunnel does before saving it.
class ReviewPage extends StatefulWidget {
  const ReviewPage(this.model, {super.key, required this.name, required this.conf, required this.profile});

  final Model model;
  final String name;
  final String conf;
  final Profile profile;

  @override
  State<ReviewPage> createState() => _ReviewPageState();
}

class _ReviewPageState extends State<ReviewPage> {
  late final _name = TextEditingController(text: widget.name);
  bool _saving = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    setState(() => _saving = true);
    try {
      await widget.model.save(_name.text.trim(), widget.conf);
      if (mounted) Navigator.of(context).popUntil((route) => route.isFirst);
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() => _saving = false);
      say(context, e.message ?? e.code);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = widget.profile;
    final problem = _saving ? null : widget.model.nameProblem(_name.text);
    final preshared = p.peers.any((peer) => peer.hasPresharedKey);
    return Screen(
      bar: const TitleBar('New tunnel'),
      content: (_) => Padding(
        padding: const EdgeInsets.only(top: 16),
        child: Column(
          spacing: 18,
          children: [
            NameField(_name, error: problem, onChanged: () => setState(() {})),
            Facts([
              Fact('Server', p.server),
              Fact('Address', p.addresses.join('\n')),
              if (p.dns.isNotEmpty) Fact('DNS', p.dns.join('\n')),
              Fact('Through the tunnel', p.traffic, mono: false),
              const Fact('Private key', 'Found', mono: false, color: Ox.green),
              if (preshared) const Fact('Preshared key', 'Found', mono: false, color: Ox.green),
            ]),
          ],
        ),
      ),
      buttons: [
        WideButton('Save tunnel', glyph: Glyph.check, onPressed: problem == null && !_saving ? _save : null),
      ],
    );
  }
}
