import 'package:material_ui/material_ui.dart';

import 'art.dart';
import 'motion.dart';
import 'theme.dart';

const cardDecoration = BoxDecoration(
  gradient: LinearGradient(
    begin: Alignment.topCenter,
    end: Alignment.bottomCenter,
    colors: [Color(0xFF23262E), Color(0xFF1C1E24)],
  ),
  border: Border.fromBorderSide(BorderSide(color: Ox.line)),
  borderRadius: BorderRadius.all(Radius.circular(18)),
);

/// A page: a bar on top, content that scrolls if it has to, and the buttons at the bottom.
class Screen extends StatelessWidget {
  const Screen({super.key, required this.bar, required this.content, this.buttons = const []});

  final Widget bar;

  /// Gets the height there is for it.
  final Widget Function(double height) content;
  final List<Widget> buttons;

  @override
  Widget build(BuildContext context) => Scaffold(
    body: DecoratedBox(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [Color(0xFF17181D), Ox.background],
          stops: [0, .45],
        ),
      ),
      child: SafeArea(
        minimum: const EdgeInsets.only(bottom: 16),
        child: Center(
          // Tablets and landscape.
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 520),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 6, 20, 4),
                  child: SizedBox(height: 48, child: bar),
                ),
                Expanded(
                  child: LayoutBuilder(
                    builder: (context, box) => SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(20, 4, 20, 16),
                      child: ConstrainedBox(
                        constraints: BoxConstraints(minHeight: (box.maxHeight - 20).clamp(0, 5000)),
                        child: content(box.maxHeight - 20),
                      ),
                    ),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 20),
                  child: Column(spacing: 10, children: buttons),
                ),
              ],
            ),
          ),
        ),
      ),
    ),
  );
}

/// The bar of the inner pages.
class TitleBar extends StatelessWidget {
  const TitleBar(this.title, {super.key, this.action});

  final String title;
  final Widget? action;

  @override
  Widget build(BuildContext context) => Row(
    spacing: 14,
    children: [
      SquareButton(Glyph.back, label: 'Back', onPressed: () => Navigator.of(context).maybePop()),
      Expanded(
        child: Semantics(
          header: true,
          child: Text(
            title,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 21, fontWeight: FontWeight.w700),
          ),
        ),
      ),
      ?action,
    ],
  );
}

class SquareButton extends StatelessWidget {
  const SquareButton(this.glyph, {super.key, required this.label, required this.onPressed});

  final Glyph glyph;
  final String label;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) => Tooltip(
    message: label,
    child: Touch(
      onTap: onPressed,
      decoration: BoxDecoration(
        color: Ox.box,
        border: Border.all(color: Ox.line),
        borderRadius: BorderRadius.circular(16),
      ),
      child: SizedBox.square(
        dimension: 46,
        child: Center(child: GlyphIcon(glyph, color: Ox.icon)),
      ),
    ),
  );
}

enum ButtonLook {
  primary([Color(0xFFF0A06A), Color(0xFFD9783F)], Color(0xFFF3B58B), Color(0xFF210F05)),
  secondary([Ox.box, Ox.box], Color(0xFF3A3E4A), Ox.text),
  danger([Color(0xFF2C1A1E), Color(0xFF2C1A1E)], Color(0xFF7A3B41), Color(0xFFFF9A9A));

  const ButtonLook(this.fill, this.border, this.text);

  final List<Color> fill;
  final Color border;
  final Color text;
}

class WideButton extends StatelessWidget {
  const WideButton(
    this.text, {
    super.key,
    this.glyph,
    this.look = ButtonLook.primary,
    required this.onPressed,
  });

  final String text;
  final Glyph? glyph;
  final ButtonLook look;
  final VoidCallback? onPressed;

  @override
  Widget build(BuildContext context) => Opacity(
    opacity: onPressed == null ? .45 : 1,
    child: Touch(
      onTap: onPressed,
      decoration: BoxDecoration(
        gradient: LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter, colors: look.fill),
        border: Border.all(color: look.border),
        borderRadius: BorderRadius.circular(18),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 56, minWidth: double.infinity),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          spacing: 10,
          children: [
            if (glyph case final glyph?) GlyphIcon(glyph, color: look.text),
            Flexible(
              child: Text(
                text,
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600, color: look.text),
              ),
            ),
          ],
        ),
      ),
    ),
  );
}

/// Something decorated that reacts to a tap, and tells screen readers it is a button.
class Touch extends StatelessWidget {
  const Touch({super.key, required this.onTap, required this.decoration, required this.child});

  final VoidCallback? onTap;
  final BoxDecoration decoration;
  final Widget child;

  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    enabled: onTap != null,
    child: Material(
      type: MaterialType.transparency,
      child: Ink(
        decoration: decoration,
        child: InkWell(
          onTap: onTap,
          borderRadius: decoration.borderRadius?.resolve(TextDirection.ltr),
          child: child,
        ),
      ),
    ),
  );
}

/// Names on the left, values on the right.
class Facts extends StatelessWidget {
  const Facts(this.facts, {super.key});

  final List<Fact> facts;

  @override
  Widget build(BuildContext context) => Container(
    decoration: cardDecoration,
    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
    child: Column(children: facts),
  );
}

class Fact extends StatelessWidget {
  const Fact(this.name, this.value, {super.key, this.mono = true, this.color = Ox.text});

  final String name;
  final String value;
  final bool mono;
  final Color color;

  @override
  Widget build(BuildContext context) => ConstrainedBox(
    constraints: const BoxConstraints(minHeight: 44),
    child: Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        spacing: 16,
        children: [
          Text(name, style: const TextStyle(fontSize: 15, color: Ox.muted)),
          Expanded(
            child: Text(
              value,
              textAlign: TextAlign.right,
              style: TextStyle(fontSize: 14, color: color, fontFamily: mono ? Ox.mono.fontFamily : null),
            ),
          ),
        ],
      ),
    ),
  );
}

class Note extends StatelessWidget {
  const Note(this.title, this.text, {super.key, this.glyph = Glyph.alert, this.color = Ox.amber});

  final String title;
  final String text;
  final Glyph glyph;
  final Color color;

  @override
  Widget build(BuildContext context) => Container(
    decoration: cardDecoration,
    padding: const EdgeInsets.all(16),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 13,
      children: [
        GlyphIcon(glyph, color: color),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 6,
            children: [
              Text(title, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
              Text(text, style: const TextStyle(fontSize: 14, height: 1.45, color: Ox.muted)),
            ],
          ),
        ),
      ],
    ),
  );
}

class Heading extends StatelessWidget {
  const Heading(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) => Semantics(
    header: true,
    child: Text(text, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
  );
}

/// A tunnel's name, up to what the app accepts as one.
class NameField extends StatelessWidget {
  const NameField(this.controller, {super.key, this.error, this.autofocus = false, required this.onChanged});

  final TextEditingController controller;
  final String? error;
  final bool autofocus;
  final VoidCallback onChanged;

  static const _shape = BorderRadius.all(Radius.circular(16));

  @override
  Widget build(BuildContext context) => TextField(
    controller: controller,
    autofocus: autofocus,
    maxLength: 40,
    onChanged: (_) => onChanged(),
    style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w500),
    decoration: InputDecoration(
      labelText: 'Name',
      counterText: '',
      errorText: error,
      errorMaxLines: 2,
      filled: true,
      fillColor: const Color(0xFF191B21),
      enabledBorder: const OutlineInputBorder(
        borderRadius: _shape,
        borderSide: BorderSide(color: Ox.copper),
      ),
      border: const OutlineInputBorder(borderRadius: _shape),
    ),
  );
}

void say(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

/// A dialog, and what the user answered.
Future<T?> ask<T>(BuildContext context, WidgetBuilder builder) => showDialog<T>(
  context: context,
  animationStyle: Animations.of(context) == Animations.none ? AnimationStyle.noAnimation : null,
  builder: builder,
);
