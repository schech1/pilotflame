// App lock: the master key (MK) that encrypts all server profiles exists in
// RAM only while the app is unlocked. On iOS it is wrapped by a Secure Enclave
// key whose use requires the app password (or current biometry) – see
// ios/Runner/KeyGuard.swift. Fail closed on platforms without KeyGuard.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'hub.dart';

enum AppLockState { unknown, notConfigured, locked, unlocked }

class PasswordPolicy {
  static String? check(String pw) {
    if (pw.length < 10) return 'Mindestens 10 Zeichen';
    final classes = [RegExp(r'[a-z]'), RegExp(r'[A-Z]'), RegExp(r'[0-9]'), RegExp(r'[^A-Za-z0-9]')]
        .where((r) => r.hasMatch(pw))
        .length;
    if (pw.length < 16 && classes < 3) return 'Unter 16 Zeichen: Gross-, Kleinbuchstaben, Ziffern/Sonderzeichen mischen';
    return null;
  }
}

class AppLock extends ChangeNotifier {
  static const _ch = MethodChannel('pilotflame/keyguard');
  static const _ss = FlutterSecureStorage(
      iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device, synchronizable: false));
  static const maxFailures = 20; // then everything is wiped

  AppLockState state = AppLockState.unknown;
  Uint8List? _mk;
  bool hardware = false, biometricEnabled = false, screenCaptured = false;
  String biometry = 'none';
  int failures = 0;
  DateTime? retryAfter;
  final _onLock = <VoidCallback>[];
  /// invite link received via pilotflame:// (handled after unlock)
  final pendingLink = ValueNotifier<String?>(null);

  Uint8List? get masterKey => state == AppLockState.unlocked ? _mk : null;
  bool get isUnlocked => state == AppLockState.unlocked && _mk != null;
  void onLock(VoidCallback cb) => _onLock.add(cb);

  Future<void> init() async {
    _ch.setMethodCallHandler((c) async {
      if (c.method == 'openUrl') pendingLink.value = c.arguments as String?;
      if (c.method == 'captured') {
        screenCaptured = c.arguments == true;
        notifyListeners();
      }
    });
    try {
      final caps = Map<String, dynamic>.from(await _ch.invokeMethod('capabilities'));
      hardware = caps['hardware'] == true;
      biometry = caps['biometry'] ?? 'none';
      biometricEnabled = caps['biometricEnabled'] == true;
      screenCaptured = caps['captured'] == true;
      state = caps['configured'] == true ? AppLockState.locked : AppLockState.notConfigured;
    } on MissingPluginException {
      state = AppLockState.notConfigured; // platform without KeyGuard: setup will fail closed
    }
    try {
      final u = await _ch.invokeMethod<String>('takePendingUrl');
      if (u != null) pendingLink.value = u;
    } catch (_) {}
    failures = int.tryParse(await _ss.read(key: 'gh.lock.fails') ?? '') ?? 0;
    final until = int.tryParse(await _ss.read(key: 'gh.lock.until') ?? '');
    retryAfter = until == null ? null : DateTime.fromMillisecondsSinceEpoch(until);
    notifyListeners();
  }

  Future<void> setup(String password) async {
    final err = PasswordPolicy.check(password);
    if (err != null) throw err;
    final mk = randomBytes(32);
    try {
      final r = Map<String, dynamic>.from(await _ch.invokeMethod('setup', {'password': password, 'mk': mk}));
      hardware = r['hardware'] == true;
    } on MissingPluginException {
      throw 'App lock is not supported on this device';
    }
    _mk = mk;
    state = AppLockState.unlocked;
    await _setFailures(0);
    notifyListeners();
  }

  Future<void> _setFailures(int n) async {
    failures = n;
    await _ss.write(key: 'gh.lock.fails', value: '$n');
    if (n >= 5) {
      final secs = 30 * (1 << (n - 5).clamp(0, 10));
      retryAfter = DateTime.now().add(Duration(seconds: secs));
      await _ss.write(key: 'gh.lock.until', value: '${retryAfter!.millisecondsSinceEpoch}');
    } else {
      retryAfter = null;
      await _ss.delete(key: 'gh.lock.until');
    }
  }

  Duration? get waitRemaining {
    final r = retryAfter;
    if (r == null) return null;
    final d = r.difference(DateTime.now());
    return d.isNegative ? null : d;
  }

  /// returns true on success; throws a user-facing message otherwise
  Future<bool> unlockWithPassword(String password) async {
    if (waitRemaining != null) throw 'Too many attempts. Try again in ${waitRemaining!.inSeconds}s';
    try {
      final mk = await _ch.invokeMethod<Uint8List>('unlockPassword', {'password': password});
      return _unlocked(mk!);
    } on PlatformException {
      await _setFailures(failures + 1);
      if (failures >= maxFailures) {
        await wipeAll();
        throw 'Too many attempts. All Pilotflame data was erased';
      }
      throw 'Wrong passcode. ${maxFailures - failures} attempts left before erase';
    }
  }

  Future<bool> unlockWithBiometric() async {
    if (!biometricEnabled) return false;
    try {
      final mk = await _ch.invokeMethod<Uint8List>('unlockBiometric', {'reason': 'Pilotflame entsperren'});
      return _unlocked(mk!);
    } on PlatformException {
      return false;
    }
  }

  Future<bool> _unlocked(Uint8List mk) async {
    _mk = mk;
    state = AppLockState.unlocked;
    await _setFailures(0);
    notifyListeners();
    return true;
  }

  Future<void> setBiometric(bool on) async {
    if (on) {
      if (_mk == null) return;
      await _ch.invokeMethod('enableBiometric', {'mk': _mk});
    } else {
      await _ch.invokeMethod('disableBiometric');
    }
    biometricEnabled = on;
    notifyListeners();
  }

  /// lock: wipe MK and notify listeners (connections, chats, peer keys are dropped)
  void lock() {
    if (state != AppLockState.unlocked) return;
    _mk?.fillRange(0, _mk!.length, 0);
    _mk = null;
    state = AppLockState.locked;
    for (final cb in _onLock) {
      cb();
    }
    notifyListeners();
  }

  Future<void> wipeAll() async {
    try {
      await _ch.invokeMethod('reset');
    } catch (_) {}
    await _ss.deleteAll();
    _mk = null;
    state = AppLockState.notConfigured;
    for (final cb in _onLock) {
      cb();
    }
    notifyListeners();
  }

  /// explicit share sheet (AirDrop/Messages); clipboard targets excluded
  static Future<void> share(String text) async {
    try {
      await _ch.invokeMethod('share', {'text': text});
    } on MissingPluginException {
      // not available
    }
  }

  static Future<void> copyEphemeral(String text, {int seconds = 60}) async {
    try {
      await _ch.invokeMethod('copyEphemeral', {'text': text, 'seconds': seconds});
    } on MissingPluginException {
      // no expiring clipboard available: do not copy sensitive data at all
    }
  }
}
