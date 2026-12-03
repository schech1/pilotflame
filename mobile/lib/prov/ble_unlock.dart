import 'dart:async';
// Owner Unlock over BLE: Noise IK (owner phone key -> device unlock key),
// bound to the device's current boot id. See firmware gh_vault.h.
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_blue_plus/flutter_blue_plus.dart';

import '../core/hub.dart';
import '../crypto/noise.dart';

const _svc = '1775244d-6b43-439b-877c-060f2d9bed08'; // unlock service (differs from setup)
const _unlockChr = '1775ff55-6b43-439b-877c-060f2d9bed08';

class UnlockException implements Exception {
  final String msg;
  UnlockException(this.msg);
  @override
  String toString() => msg;
}

/// Core protocol (transport independent, unit-testable)
class UnlockSession {
  final HandshakeIK hs;
  final Uint8List secret;
  CipherState? _tx, _rx;
  UnlockSession._(this.hs, this.secret);

  static Future<UnlockSession> create(
      {required Uint8List inst, required Uint8List unlockPk, required KeyPair25519 holder, required Uint8List secret}) async {
    final hs = await HandshakeIK.create(
        initiator: true, prologue: [...utf8.encode('Pilotflame-Unlock/1'), ...inst], s: holder, rs: unlockPk);
    return UnlockSession._(hs, secret);
  }

  Future<Uint8List> msg1() async => Uint8List.fromList([0x01, 1, ...await hs.writeMsg1(const [])]);

  Future<Uint8List> msg3(Uint8List resp2) async {
    if (resp2.isEmpty || resp2[0] != 0x02) throw UnlockException('Hub rejected the unlock');
    final info = jsonDecode(utf8.decode(await hs.readMsg2(resp2.sublist(1))));
    final (t, r, _) = await hs.split();
    _tx = t;
    _rx = r;
    // 'now' lets the hub join the time-based relay channels right away (no NTP wait)
    final body = utf8.encode(jsonEncode({'boot': info['boot'], 'secret': b64u(secret),
        'now': DateTime.now().millisecondsSinceEpoch ~/ 1000}));
    return Uint8List.fromList([0x03, ...await _tx!.encrypt(const [], body)]);
  }

  Future<bool> finish(Uint8List resp3) async {
    if (resp3.isEmpty || resp3[0] != 0x03) return false;
    final ok = jsonDecode(utf8.decode(await _rx!.decrypt(const [], resp3.sublist(1))))['ok'] == true;
    _tx?.wipe();
    _rx?.wipe();
    return ok;
  }
}

/// iOS reports "unknown" right after app start: wait until Bluetooth is really on
Future<void> waitBluetoothOn() async {
  try {
    await FlutterBluePlus.adapterState
        .where((s) => s == BluetoothAdapterState.on)
        .first
        .timeout(const Duration(seconds: 6));
  } on TimeoutException {
    throw UnlockException('Turn on Bluetooth and allow Pilotflame to use it '
        '(Settings > Pilotflame > Bluetooth)');
  }
}

class BleUnlocker {
  /// scan for a locked device with the given short id (PF-LOCK-xxxx)
  static Future<BluetoothDevice> find(String shortId, {Duration timeout = const Duration(seconds: 15)}) async {
    final want = 'PF-LOCK-$shortId';
    await waitBluetoothOn();
    await FlutterBluePlus.startScan(withNames: [want], timeout: timeout);
    try {
      final r = await FlutterBluePlus.scanResults
          .expand((l) => l)
          .firstWhere((r) => r.advertisementData.advName == want || r.device.platformName == want)
          .timeout(timeout);
      return r.device;
    } catch (_) {
      throw UnlockException('Hub $want not found. Make sure it is on and nearby');
    } finally {
      await FlutterBluePlus.stopScan();
    }
  }

  static Future<void> unlock(
      {required String shortId, required Uint8List inst, required Uint8List unlockPk,
      required KeyPair25519 holder, required Uint8List secret}) async {
    final dev = await find(shortId);
    await dev.connect(license: License.nonprofit, timeout: const Duration(seconds: 20));
    try {
      final services = await dev.discoverServices();
      final svc = services.where((s) => s.uuid == Guid(_svc)).firstOrNull ??
          (throw UnlockException('Hub is not waiting to be unlocked'));
      final chr = svc.characteristics.where((c) => c.uuid == Guid(_unlockChr)).firstOrNull ??
          (throw UnlockException('Hub firmware is out of date'));
      Future<Uint8List> x(Uint8List d) async {
        await chr.write(d, allowLongWrite: d.length > 180);
        return Uint8List.fromList(await chr.read());
      }

      final s = await UnlockSession.create(inst: inst, unlockPk: unlockPk, holder: holder, secret: secret);
      final r2 = await x(await s.msg1());
      final r4 = await x(await s.msg3(r2));
      if (!await s.finish(r4)) throw UnlockException('Unlock failed');
    } finally {
      await dev.disconnect();
    }
  }
}

/// Which hubs are advertising "PF-LOCK-xxxx" right now (started, waiting for
/// the owner phone). Only the short id is read from the advertisement; nothing
/// is connected or sent. Results older than [_fresh] count as unknown.
class LockedHubs extends ChangeNotifier {
  LockedHubs._();
  static final instance = LockedHubs._();
  static const _fresh = Duration(seconds: 45);
  final Map<String, DateTime> _seen = {};
  bool _scanning = false;

  bool isLocked(String shortId) {
    final t = _seen[shortId.toUpperCase()];
    return t != null && DateTime.now().difference(t) < _fresh;
  }

  /// The hub answered over the network: it is no longer locked. Called from
  /// build, so it does not notify (the caller already shows "online").
  void clear(String shortId) => _seen.remove(shortId.toUpperCase());

  /// Short passive scan; skipped while Bluetooth is off or another scan runs
  /// (setup, unlock), so it never prompts or interferes.
  Future<void> refresh({Duration duration = const Duration(seconds: 6)}) async {
    if (_scanning || FlutterBluePlus.isScanningNow) return;
    var st = FlutterBluePlus.adapterStateNow;
    if (st == BluetoothAdapterState.unknown) {
      st = await FlutterBluePlus.adapterState.first.timeout(const Duration(seconds: 2),
          onTimeout: () => BluetoothAdapterState.unknown);
    }
    if (st != BluetoothAdapterState.on) return;
    _scanning = true;
    StreamSubscription? sub;
    try {
      sub = FlutterBluePlus.onScanResults.listen((rs) {
        for (final r in rs) {
          final n = r.advertisementData.advName.isNotEmpty ? r.advertisementData.advName : r.device.platformName;
          if (!n.startsWith('PF-LOCK-')) continue;
          _seen[n.substring(8).toUpperCase()] = DateTime.now();
          notifyListeners();
        }
      });
      await FlutterBluePlus.startScan(withKeywords: ['PF-LOCK-'], timeout: duration);
      await FlutterBluePlus.isScanning.where((s) => !s).first.timeout(duration + const Duration(seconds: 2));
    } catch (_) {
      // scanning is best effort
    } finally {
      await sub?.cancel();
      _scanning = false;
      notifyListeners();
    }
  }
}
