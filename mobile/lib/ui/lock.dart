import 'dart:async';

import 'package:flutter/material.dart';

import '../core/keyguard.dart';
import '../main.dart';
import 'theme.dart';

class LockScreen extends StatefulWidget {
  const LockScreen({super.key});
  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  final pw = TextEditingController(), pw2 = TextEditingController();
  String? error;
  bool busy = false, obscure = true;
  Timer? _tick;

  @override
  void initState() {
    super.initState();
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (appLock.waitRemaining != null && mounted) setState(() {});
    });
    WidgetsBinding.instance.addPostFrameCallback((_) => _tryBiometric());
  }

  @override
  void dispose() {
    _tick?.cancel();
    pw.dispose();
    pw2.dispose();
    super.dispose();
  }

  Future<void> _tryBiometric() async {
    if (appLock.state == AppLockState.locked && appLock.biometricEnabled) {
      if (await appLock.unlockWithBiometric()) await store.load();
    }
  }

  Future<void> _go() async {
    setState(() {
      busy = true;
      error = null;
    });
    try {
      if (appLock.state == AppLockState.notConfigured) {
        if (pw.text != pw2.text) throw 'Passcodes don\'t match';
        await appLock.setup(pw.text);
      } else {
        await appLock.unlockWithPassword(pw.text);
      }
      await store.load();
    } catch (e) {
      setState(() => error = errorText(e));
    } finally {
      pw.clear();
      pw2.clear();
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final setup = appLock.state == AppLockState.notConfigured;
    final wait = appLock.waitRemaining;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ListView(shrinkWrap: true, padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 24), children: [
            Center(
              child: Container(
                width: 64, height: 64,
                decoration: BoxDecoration(color: okColor(context).withValues(alpha: 0.14), borderRadius: BorderRadius.circular(20)),
                child: Icon(Icons.lock_rounded, size: 30, color: okColor(context)),
              ),
            ),
            const SizedBox(height: 20),
            Text(setup ? 'Create a passcode' : 'Pilotflame',
                textAlign: TextAlign.center, style: Theme.of(context).textTheme.headlineSmall),
            const SizedBox(height: 8),
            Hint(setup ? "It can't be reset. After 20 wrong attempts, all data on this phone is erased."
                : 'Enter your passcode', align: TextAlign.center),
            const SizedBox(height: 28),
            TextField(
              controller: pw,
              obscureText: obscure,
              autocorrect: false,
              enableSuggestions: false,
              enabled: wait == null,
              decoration: InputDecoration(
                hintText: 'Passcode',
                suffixIcon: IconButton(
                    icon: Icon(obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined),
                    onPressed: () => setState(() => obscure = !obscure)),
              ),
              onSubmitted: setup ? null : (_) => _go(),
            ),
            if (setup) ...[
              const SizedBox(height: 12),
              TextField(controller: pw2, obscureText: true, autocorrect: false, enableSuggestions: false,
                  decoration: const InputDecoration(hintText: 'Confirm passcode')),
            ],
            const SizedBox(height: 16),
            FilledButton(onPressed: busy || wait != null ? null : _go, child: Text(setup ? 'Continue' : 'Unlock')),
            if (!setup && appLock.biometricEnabled)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: TextButton.icon(
                    onPressed: _tryBiometric,
                    icon: const Icon(Icons.face_rounded),
                    label: Text(appLock.biometry == 'touchID' ? 'Use Touch ID' : 'Use Face ID')),
              ),
            if (wait != null) Padding(padding: const EdgeInsets.only(top: 12),
                child: Hint('Try again in ${wait.inSeconds}s', align: TextAlign.center)),
            if (error != null) ErrorLine(error!),
            if (!appLock.hardware && appLock.state != AppLockState.unknown)
              const Padding(padding: EdgeInsets.only(top: 16),
                  child: Hint('Secure Enclave not available on this device.', align: TextAlign.center)),
          ]),
        ),
      ),
    );
  }
}
