import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'art.dart';
import 'model.dart';
import 'motion.dart';
import 'theme.dart';
import 'widgets.dart';

class SettingsPage extends StatelessWidget {
  const SettingsPage(this.model, {super.key});

  final Model model;

  Future<void> _chooseAnimations(BuildContext context) async {
    final choice = await ask<Animations>(
      context,
      (context) => SimpleDialog(
        title: const Text('Animations'),
        children: [for (final a in Animations.values) _Choice(a, chosen: a == model.animations)],
      ),
    );
    if (choice != null) await model.setAnimations(choice);
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final s = model.status;
      return Screen(
        bar: const TitleBar('Settings'),
        content: (_) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            const SizedBox(),
            const Heading('Android'),
            _Rows([
              _Row(
                Glyph.lock,
                'Always-on and kill switch',
                'Block traffic whenever the tunnel is down',
                value: s.active && s.lockdown ? 'On' : null,
                onTap: () =>
                    Navigator.of(context)
                        .push(MaterialPageRoute<void>(builder: (_) => KillSwitchPage(model))),
              ),
              _Row(
                Glyph.battery,
                'Battery',
                'Let Android keep the tunnel running',
                value: model.batteryAllowed ? 'Allowed' : null,
                onTap: () => _try(context, model.openBatterySettings),
              ),
            ]),
            const SizedBox(),
            const Heading('App'),
            _Rows([
              _Row(
                Glyph.spark,
                'Animations',
                model.animations.description,
                value: model.animations.title,
                onTap: () => _try(context, () => _chooseAnimations(context)),
              ),
            ]),
            const SizedBox(),
            const Heading('Troubleshooting'),
            _Rows([
              _Row(
                Glyph.file,
                'Save report',
                'Log and network state, without your keys',
                onTap: () => _try(context, model.saveReport),
              ),
            ]),
            if (s.measurement case final m?) ...[
              const SizedBox(),
              Heading(s.active ? 'This connection' : 'Last connection'),
              Facts([for (final (name, value) in m.rows) Fact(name.trim(), value, mono: false)]),
            ],
            const SizedBox(),
            const Row(
              spacing: 12,
              children: [
                Shield(ShieldState.on, height: 38, rings: false),
                Text(
                  'OxiWG for Android\nMIT or Apache-2.0',
                  style: TextStyle(fontSize: 13.5, color: Ox.muted),
                ),
              ],
            ),
          ],
        ),
      );
    },
  );
}

Future<void> _try(BuildContext context, Future<void> Function() action) async {
  try {
    await action();
  } on PlatformException catch (e) {
    if (context.mounted) say(context, e.message ?? e.code);
  }
}

class _Rows extends StatelessWidget {
  const _Rows(this.rows);

  final List<_Row> rows;

  @override
  Widget build(BuildContext context) => DecoratedBox(
    decoration: cardDecoration,
    child: Column(children: rows),
  );
}

class _Row extends StatelessWidget {
  const _Row(this.glyph, this.title, this.text, {this.value, required this.onTap});

  final Glyph glyph;
  final String title;
  final String text;

  /// How it is set.
  final String? value;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Touch(
    onTap: onTap,
    decoration: const BoxDecoration(borderRadius: BorderRadius.all(Radius.circular(18))),
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Row(
        spacing: 13,
        children: [
          _Badge(GlyphIcon(glyph, size: 21, color: Ox.copperLight)),
          Expanded(child: _Titled(title, text)),
          if (value case final value?)
            Text(value, style: const TextStyle(fontSize: 14, color: Ox.muted))
          else
            const GlyphIcon(Glyph.right, size: 20, color: Ox.muted),
        ],
      ),
    ),
  );
}

class _Badge extends StatelessWidget {
  const _Badge(this.child);

  final Widget child;

  @override
  Widget build(BuildContext context) => Container(
    width: 40,
    height: 40,
    alignment: Alignment.center,
    decoration: const BoxDecoration(
      color: Color(0xFF3A241B),
      borderRadius: BorderRadius.all(Radius.circular(13)),
    ),
    child: child,
  );
}

class _Titled extends StatelessWidget {
  const _Titled(this.title, this.text);

  final String title;
  final String text;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    spacing: 3,
    children: [
      Text(title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
      Text(text, style: const TextStyle(fontSize: 13.5, height: 1.4, color: Ox.muted)),
    ],
  );
}

class _Choice extends StatelessWidget {
  const _Choice(this.animations, {required this.chosen});

  final Animations animations;
  final bool chosen;

  @override
  Widget build(BuildContext context) => Semantics(
    selected: chosen,
    child: SimpleDialogOption(
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
      onPressed: () => Navigator.of(context).pop(animations),
      child: Row(
        spacing: 13,
        children: [
          Expanded(child: _Titled(animations.title, animations.description)),
          if (chosen) const GlyphIcon(Glyph.check, color: Ox.copperLight),
        ],
      ),
    ),
  );
}

/// How to turn on Android's own kill switch: no app can do it by itself.
class KillSwitchPage extends StatelessWidget {
  const KillSwitchPage(this.model, {super.key});

  final Model model;

  static const _steps = [
    ('Open the VPN settings', 'The button below takes you there.'),
    ('Tap the gear next to OxiWG', 'It shows up after your first connection.'),
    ('Turn on Always-on VPN', 'Android starts the tunnel by itself, also after a restart.'),
    ('Turn on Block connections without VPN', 'This is the kill switch.'),
  ];

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) => Screen(
      bar: const TitleBar('Kill switch'),
      content: (_) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 20,
        children: [
          const SizedBox(),
          const Text(
            'On Android the kill switch belongs to the system, so you turn it on there.',
            style: TextStyle(fontSize: 16, height: 1.5),
          ),
          for (final (i, (title, text)) in _steps.indexed)
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 14,
              children: [
                _Badge(
                  Text(
                    '${i + 1}',
                    style: const TextStyle(fontWeight: FontWeight.w700, color: Ox.copperLight),
                  ),
                ),
                Expanded(child: _Titled(title, text)),
              ],
            ),
          if (model.status.active && model.status.lockdown)
            const Note(
              'The kill switch is on',
              'Without the tunnel there is no internet, also when you disconnect on purpose. '
                  'Turn it off in the same place.',
              glyph: Glyph.lock,
              color: Ox.green,
            )
          else
            const Note(
              'Without the tunnel there is no internet',
              'That includes the times you disconnect on purpose. Turn it off in the same place.',
            ),
        ],
      ),
      buttons: [WideButton('Open VPN settings', onPressed: () => _try(context, model.openVpnSettings))],
    ),
  );
}
