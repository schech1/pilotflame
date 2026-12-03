import 'package:flutter/material.dart';

import 'core/keyguard.dart';
import 'core/store.dart';
import 'ui/home.dart';
import 'ui/lock.dart';
import 'ui/theme.dart';

final appLock = AppLock();
final store = Store(appLock);

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await appLock.init();
  runApp(const PilotflameApp());
}

class PilotflameApp extends StatefulWidget {
  const PilotflameApp({super.key});
  @override
  State<PilotflameApp> createState() => _PilotflameAppState();
}

class _PilotflameAppState extends State<PilotflameApp> with WidgetsBindingObserver {
  final _nav = GlobalKey<NavigatorState>();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    appLock.addListener(_onLockChange);
  }

  void _onLockChange() {
    // after locking, never leave any decrypted screen on the stack
    if (!appLock.isUnlocked) _nav.currentState?.popUntil((r) => r.isFirst);
    setState(() {});
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    // leaving the app or locking the phone locks Pilotflame: MK, sessions,
    // peer keys and ephemeral chats are discarded; resume requires re-auth
    if (s == AppLifecycleState.paused || s == AppLifecycleState.hidden || s == AppLifecycleState.detached) {
      appLock.lock();
    }
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: _nav,
      title: 'Pilotflame',
      debugShowCheckedModeBanner: false,
      theme: buildTheme(Brightness.light),
      darkTheme: buildTheme(Brightness.dark),
      themeMode: ThemeMode.system,
      builder: (context, child) => Stack(children: [
        child!,
        // screen recording / mirroring detected: hide all content (iOS cannot block screenshots)
        if (appLock.screenCaptured)
          const Positioned.fill(
            child: ColoredBox(
              color: Colors.black,
              child: Center(
                child: Text('Screen recording is on.\nContent hidden.',
                    textAlign: TextAlign.center, style: TextStyle(color: Colors.white, fontSize: 18)),
              ),
            ),
          ),
      ]),
      home: appLock.isUnlocked ? const HomeScreen() : const LockScreen(),
    );
  }
}
