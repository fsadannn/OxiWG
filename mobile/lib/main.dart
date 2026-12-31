import 'package:material_ui/material_ui.dart';

import 'home.dart';
import 'model.dart';
import 'theme.dart';

void main() => runApp(const OxiWgApp());

class OxiWgApp extends StatefulWidget {
  const OxiWgApp({super.key});

  @override
  State<OxiWgApp> createState() => _OxiWgAppState();
}

class _OxiWgAppState extends State<OxiWgApp> {
  final _model = Model();
  late final AppLifecycleListener _lifecycle;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onResume: () => _model.watch(true),
      onInactive: () => _model.watch(false),
    );
    _model.watch(true);
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _model.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      MaterialApp(title: 'OxiWG', theme: theme(), debugShowCheckedModeBanner: false, home: HomePage(_model));
}
