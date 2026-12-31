import 'package:material_ui/material_ui.dart';

import 'motion.dart';

/// Colors of the approved designs.
abstract final class Ox {
  static const copper = Color(0xFFD9783F);
  static const copperLight = Color(0xFFF0A06A);
  static const green = Color(0xFF3DD68C);
  static const amber = Color(0xFFF0B145);
  static const red = Color(0xFFFF8B8B);
  static const text = Color(0xFFECEEF3);
  static const muted = Color(0xFFA3A9B8);
  static const icon = Color(0xFFC9CDD8);
  static const line = Color(0xFF2F323C);
  static const box = Color(0xFF1F2128);
  static const background = Color(0xFF111216);

  static const mono = TextStyle(fontFamily: 'packages/oxiwg_fonts/JetBrains Mono');
}

/// [still]: without any movement.
ThemeData theme({bool still = false}) => ThemeData(
  splashFactory: still ? NoSplash.splashFactory : null,
  pageTransitionsTheme: still
      ? const PageTransitionsTheme(builders: {TargetPlatform.android: NoTransitions()})
      : null,
  fontFamily: 'packages/oxiwg_fonts/Inter',
  // Material spaces letters out, for Roboto.
  textTheme: const TextTheme(
    bodyLarge: TextStyle(letterSpacing: 0),
    bodyMedium: TextStyle(letterSpacing: 0),
    bodySmall: TextStyle(letterSpacing: 0),
    labelLarge: TextStyle(letterSpacing: 0),
  ),
  scaffoldBackgroundColor: Ox.background,
  colorScheme: ColorScheme.fromSeed(
    seedColor: Ox.copper,
    primary: Ox.copperLight,
    surface: Ox.background,
    onSurface: Ox.text,
    brightness: Brightness.dark,
  ),
  dialogTheme: const DialogThemeData(backgroundColor: Color(0xFF2B2D34)),
  snackBarTheme: const SnackBarThemeData(behavior: SnackBarBehavior.floating),
);
