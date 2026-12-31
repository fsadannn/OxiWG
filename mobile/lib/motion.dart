import 'package:material_ui/material_ui.dart';

/// How much moves: the user's choice, with the same names as in the desktop app.
enum Animations {
  full('Full', "The shield's rings move all the time while you look at it"),
  reduced('Reduced', 'Only when the state changes'),
  none('None', 'Nothing moves');

  const Animations(this.title, this.description);

  final String title;
  final String description;

  /// The choice, unless the phone has animations turned off.
  static Animations of(BuildContext context) => MediaQuery.disableAnimationsOf(context)
      ? none
      : context.dependOnInheritedWidgetOfExactType<Motion>()?.animations ?? reduced;
}

class Motion extends InheritedWidget {
  const Motion(this.animations, {super.key, required super.child});

  final Animations animations;

  @override
  bool updateShouldNotify(Motion old) => animations != old.animations;
}

/// Pages that change at once.
class NoTransitions extends PageTransitionsBuilder {
  const NoTransitions();

  @override
  Duration get transitionDuration => Duration.zero;

  @override
  Widget buildTransitions<T>(
    PageRoute<T> route,
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
    Widget child,
  ) => child;
}
