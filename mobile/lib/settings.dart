import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'art.dart';
import 'model.dart';
import 'theme.dart';
import 'widgets.dart';

class SettingsPage extends StatelessWidget {
  const SettingsPage(this.model, {super.key});

  final Model model;

  Future<void> _saveReport(BuildContext context) async {
    try {
      await model.saveReport();
    } on PlatformException catch (e) {
      if (context.mounted) say(context, e.message ?? e.code);
    }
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
            const Heading('Troubleshooting'),
            Touch(
              onTap: () => _saveReport(context),
              decoration: cardDecoration,
              child: const Padding(
                padding: EdgeInsets.all(16),
                child: Row(
                  spacing: 13,
                  children: [
                    DecoratedBox(
                      decoration: BoxDecoration(
                        color: Color(0xFF3A241B),
                        borderRadius: BorderRadius.all(Radius.circular(13)),
                      ),
                      child: Padding(
                        padding: EdgeInsets.all(9.5),
                        child: GlyphIcon(Glyph.file, size: 21, color: Ox.copperLight),
                      ),
                    ),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        spacing: 3,
                        children: [
                          Text('Save report', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
                          Text(
                            'Log and network state, without your keys',
                            style: TextStyle(fontSize: 13.5, height: 1.4, color: Ox.muted),
                          ),
                        ],
                      ),
                    ),
                    GlyphIcon(Glyph.right, size: 20, color: Ox.muted),
                  ],
                ),
              ),
            ),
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
