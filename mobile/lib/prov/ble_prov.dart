// BLE provisioning client for the Pilotflame firmware (protocomm over NimBLE,
// Security 2). Wi-Fi credentials are sent only inside the authenticated,
// AES-GCM encrypted Security-2 session.
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_blue_plus/flutter_blue_plus.dart';

import 'pb.dart';
import 'sec2.dart';
import 'setup_job.dart';

/// protocomm service UUID (LSB-first bytes 07 ed 9b 2d ... 75 17 in firmware)
const _serviceUuid = '1775244d-6b43-439b-877c-060f2d9bed07';
String _chr(int u16) => '1775${u16.toRadixString(16).padLeft(4, '0')}-6b43-439b-877c-060f2d9bed07';
const provUsername = 'wifiprov';

class WifiNetwork {
  final String ssid;
  final int rssi, auth, channel;
  WifiNetwork(this.ssid, this.rssi, this.auth, this.channel);
  bool get open => auth == 0;
}

enum ProvState { connecting, connected, failedAuth, failedNotFound, failed }

class ProvStatus {
  final ProvState state;
  final String? ip;
  ProvStatus(this.state, [this.ip]);
}

class FlameDevice {
  final BluetoothDevice dev;
  final String name;
  final int rssi;
  FlameDevice(this.dev, this.name, this.rssi);
}

class BleProvisioner {
  /// Boards without a display (PROV_PF-B-…) use this fixed setup code;
  /// ownership there is confirmed with the hub's button instead.
  static const headlessCode = 'pilotflame';

  BluetoothDevice? _dev;
  final Map<String, BluetoothCharacteristic> _chars = {};
  Sec2Session? _sess;
  StreamSubscription<void>? _servicesReset;
  StreamSubscription<BluetoothConnectionState>? _linkState;
  late final _jobs = SetupJobClient(_configExchange);

  /// Scan for Pilotflame devices in setup mode (advertised name PROV_PF-xxxx).
  static Stream<List<FlameDevice>> scan({Duration timeout = const Duration(seconds: 10)}) {
    late StreamController<List<FlameDevice>> ctl;
    StreamSubscription? results;
    Timer? end;
    var cancelled = false;
    ctl = StreamController<List<FlameDevice>>(onListen: () async {
      try {
        await FlutterBluePlus.adapterState.where((s) => s == BluetoothAdapterState.on)
            .first.timeout(const Duration(seconds: 5), onTimeout: () =>
                throw Sec2Exception('Turn on Bluetooth and allow Pilotflame to use it.'));
        if (cancelled) return;
        results = FlutterBluePlus.scanResults.listen((rs) {
          if (cancelled) return;
          ctl.add(rs.where((r) => r.advertisementData.advName.startsWith('PROV_PF-') ||
              r.device.platformName.startsWith('PROV_PF-')).map((r) => FlameDevice(r.device,
              r.advertisementData.advName.isNotEmpty ? r.advertisementData.advName : r.device.platformName, r.rssi)).toList());
        }, onError: ctl.addError);
        await FlutterBluePlus.startScan(withServices: [Guid(_serviceUuid)], timeout: timeout,
            continuousUpdates: true, removeIfGone: const Duration(seconds: 3));
        if (cancelled) { await stopScan(); return; }
        end = Timer(timeout, () { if (!ctl.isClosed) unawaited(ctl.close()); });
      } catch (e, st) {
        if (!cancelled) { ctl.addError(e, st); unawaited(ctl.close()); }
      }
    }, onCancel: () async {
      cancelled = true;
      end?.cancel();
      await results?.cancel();
      await stopScan();
    });
    return ctl.stream;
  }

  static Future<void> stopScan() => FlutterBluePlus.stopScan();

  static Future<BluetoothDevice?> _findByName(String name) async {
    final found = Completer<BluetoothDevice?>();
    final sub = FlutterBluePlus.scanResults.listen((rs) {
      for (final r in rs) {
        if (!found.isCompleted && (r.advertisementData.advName == name || r.device.platformName == name)) {
          found.complete(r.device);
        }
      }
    });
    try {
      await FlutterBluePlus.startScan(withServices: [Guid(_serviceUuid)], timeout: const Duration(seconds: 6));
      return await found.future.timeout(const Duration(seconds: 6), onTimeout: () => null);
    } catch (_) {
      return null;
    } finally {
      await sub.cancel();
      await FlutterBluePlus.stopScan();
    }
  }

  String? _pw; // kept in RAM only until setup completes, for reconnects

  bool get hasPendingJob => _jobs.hasPendingJob;

  bool get hasCredentials => _dev != null && _pw != null;

  bool get isConnected => _dev?.isConnected == true && _sess != null;

  /// The BLE link itself is up (a Security-2 session may still need rebuilding).
  bool get linkUp => _dev?.isConnected == true;

  /// BLE links drop (Wi-Fi coexistence, phone sleep): rebuild the Security-2 session
  Future<void> ensureConnected() async {
    if (isConnected) return;
    if (_dev == null || _pw == null) throw Sec2Exception('Bluetooth connection lost');
    await reconnect();
  }

  Future<void> connect(BluetoothDevice d, String setupPassword) async {
    await _servicesReset?.cancel();
    _sess?.wipe();
    _sess = null;
    _chars.clear();
    _dev = d;
    _pw = setupPassword;
    // The ESP picks a new random BLE address on every boot/setup start, so a
    // device chosen before a restart can never connect. Between attempts look
    // it up again by its stable name (PROV_PF-xxxx) and use the fresh entry.
    final name = d.advName.isNotEmpty ? d.advName : d.platformName;
    for (var attempt = 1;; attempt++) {
      try {
        await d.connect(license: License.nonprofit, timeout: const Duration(seconds: 15));
        break;
      } catch (_) {
        if (attempt >= 3) {
          throw Sec2Exception("Can't reach the hub. Move closer and check that it shows Setup.");
        }
        try { await d.disconnect(); } catch (_) {}
        final fresh = name.isEmpty ? null : await _findByName(name);
        if (fresh != null) { d = fresh; _dev = d; }
      }
    }
    await _linkState?.cancel();
    _linkState = d.connectionState.listen((s) {
      if (s == BluetoothConnectionState.disconnected) {
        _sess?.wipe();
        _sess = null;
      }
    });
    final services = await d.discoverServices();
    final svc = services.firstWhere((s) => s.uuid == Guid(_serviceUuid),
        orElse: () => throw Sec2Exception('This is not a Pilotflame in setup mode'));
    final names = {0xFF50: 'prov-scan', 0xFF51: 'prov-session', 0xFF52: 'prov-config', 0xFF53: 'proto-ver', 0xFF54: 'gh-cfg'};
    for (final c in svc.characteristics) {
      names.forEach((u, n) {
        if (c.uuid == Guid(_chr(u))) _chars[n] = c;
      });
    }
    // Espressif also exposes the endpoint name in the 0x2901 descriptor.
    // Resolve by name when a phone has a different characteristic UUID mapping.
    if (!_chars.containsKey('gh-cfg')) {
      for (final c in svc.characteristics) {
        for (final desc in c.descriptors.where((d) => d.uuid == Guid('2901'))) {
          final name = utf8.decode(await desc.read(), allowMalformed: true).replaceAll('\u0000', '');
          if (names.containsValue(name)) _chars[name] = c;
        }
      }
    }
    for (final n in ['prov-session', 'prov-config', 'prov-scan', 'proto-ver', 'gh-cfg']) {
      if (!_chars.containsKey(n)) {
        throw Sec2Exception(
          'Hub firmware is out of date ($n missing)');
      }
    }
    // capability check (plaintext version endpoint)
    final ver = jsonDecode(utf8.decode(await _raw('proto-ver', utf8.encode('---'))));
    if (ver['prov']?['sec_ver'] != 2) throw Sec2Exception('Unsupported hub firmware');
    if (ver['prov']?['sec_patch_ver'] != 1) throw Sec2Exception('unbekannte Security-2-Version');
    // Security 2 session (mutual authentication with the per-device password)
    final hs = Sec2Handshake(provUsername, setupPassword);
    final r0 = await _raw('prov-session', hs.cmd0());
    final r1 = await _raw('prov-session', await hs.resp0ToCmd1(r0));
    _sess = hs.resp1(r1);
    _servicesReset = d.onServicesReset.listen((_) {
      _sess?.wipe();
      _sess = null;
      _chars.clear();
    });
  }

  /// Force fresh GATT discovery AND Security 2, even if iOS still says connected.
  Future<void> reconnect() async {
    final d = _dev, password = _pw;
    if (d == null || password == null) throw Sec2Exception('Start setup again');
    await _servicesReset?.cancel();
    _sess?.wipe();
    _sess = null;
    _chars.clear();
    if (d.isConnected) await d.disconnect();
    await connect(d, password);
  }

  Future<Uint8List> _raw(String ep, List<int> data) async {
    final c = _chars[ep] ?? (throw Sec2Exception('Bluetooth connection lost'));
    await c.write(data, allowLongWrite: data.length > 180, timeout: 10);
    try {
      return Uint8List.fromList(await c.read(timeout: 8));
    } catch (_) {
      // protocomm keeps the response until the next write: re-reading is safe
      // and keeps the Security-2 counter in step without a new handshake.
      if (_dev?.isConnected != true) rethrow;
      return Uint8List.fromList(await c.read(timeout: 8));
    }
  }

  Future<void> _secureTail = Future.value();
  Future<Uint8List> _secure(String ep, List<int> data) {
    final result = Completer<Uint8List>();
    _secureTail = _secureTail.then((_) async {
      try { result.complete(await _secureNow(ep, data)); }
      catch (e, st) { result.completeError(e, st); }
    });
    return result.future;
  }

  Future<Uint8List> _secureNow(String ep, List<int> data) async {
    await ensureConnected();
    final s = _sess ?? (throw Sec2Exception('Bluetooth connection lost'));
    try {
      return await s.decrypt(await _raw(ep, await s.encrypt(data)));
    } catch (_) {
      // A lost write/read may have advanced the device's Security-2 IV. Never
      // reuse this session on retry: authenticate again over a fresh BLE link.
      s.wipe();
      if (identical(_sess, s)) _sess = null;
      rethrow;
    }
  }

  Future<List<WifiNetwork>> scanWifi() async {
    // WiFiScanPayload{msg=TypeCmdScanStart(0), cmd_scan_start(10){blocking=1}}
    final start = PbWriter()..varint(1, 1);
    await _secure('prov-scan', (PbWriter()..message(10, start.toBytes())).toBytes());
    // status
    final st = PbReader(await _secure('prov-scan', (PbWriter()..varint(1, 2)..message(12, Uint8List(0))).toBytes()));
    final count = st.msg(13)?.int_(2) ?? 0;
    final out = <WifiNetwork>[];
    for (var i = 0; i < count; i += 4) {
      final req = PbWriter()
        ..varint(1, i)
        ..varint(2, (count - i) < 4 ? count - i : 4);
      final r = PbReader(await _secure('prov-scan', (PbWriter()..varint(1, 4)..message(14, req.toBytes())).toBytes()));
      for (final e in r.msg(15)?.msgs(1) ?? <PbReader>[]) {
        final ssid = utf8.decode(e.bytes(1) ?? [], allowMalformed: true);
        var rssi = e.int_(3);
        if (rssi > 0x7fffffff) rssi -= 1 << 64; // int32 negative as varint
        if (ssid.isNotEmpty) out.add(WifiNetwork(ssid, rssi, e.int_(5), e.int_(2)));
      }
    }
    // strongest first, de-duplicated
    out.sort((a, b) => b.rssi.compareTo(a.rssi));
    final seen = <String>{};
    return out.where((n) => seen.add(n.ssid)).toList();
  }

  Future<void> setWifi(String ssid, String passphrase) async {
    final cfg = PbWriter()
      ..bytes(1, utf8.encode(ssid))
      ..bytes(2, utf8.encode(passphrase));
    final r = PbReader(await _secure('prov-config', (PbWriter()..varint(1, 2)..message(12, cfg.toBytes())).toBytes()));
    if ((r.msg(13)?.int_(1) ?? 1) != 0) throw Sec2Exception('Hub rejected the Wi-Fi details');
    final a = PbReader(await _secure('prov-config', (PbWriter()..varint(1, 4)..message(14, Uint8List(0))).toBytes()));
    if ((a.msg(15)?.int_(1) ?? 1) != 0) throw Sec2Exception('Hub could not apply the Wi-Fi details');
  }

  Future<ProvStatus> status() async {
    final r = PbReader(await _secure('prov-config', (PbWriter()..message(10, Uint8List(0))).toBytes()));
    final s = r.msg(11);
    if (s == null) return ProvStatus(ProvState.connecting);
    switch (s.int_(2)) {
      case 0:
        return ProvStatus(ProvState.connected, utf8.decode(s.msg(11)?.bytes(1) ?? []));
      case 1:
        return ProvStatus(ProvState.connecting);
      default:
        if (s.has(10)) {
          return ProvStatus(s.int_(10) == 0 ? ProvState.failedAuth : ProvState.failedNotFound);
        }
        return ProvStatus(ProvState.failed);
    }
  }

  /// Poll until connected / failed (max ~40 s)
  Future<ProvStatus> waitConnected() async {
    final clock = Stopwatch()..start();
    while (clock.elapsed < const Duration(seconds: 35)) {
      final s = await status();
      if (s.state != ProvState.connecting) return s;
      await Future<void>.delayed(const Duration(milliseconds: 300));
    }
    return ProvStatus(ProvState.failed);
  }

  /// Pilotflame custom endpoint: remember network, name, relay, mode.
  /// Response contains public identity, IP and (operator only) claim code.
  Future<Map<String, dynamic>> ghConfig(Map<String, dynamic> req) async {
    // Rebuild a lost/reset connection before inspecting the endpoint cache.
    await ensureConnected();
    if (!_chars.containsKey('gh-cfg')) await reconnect();
    if (!_chars.containsKey('gh-cfg')) throw Sec2Exception('Hub firmware is out of date');
    return _jobs.run(req);
  }

  Future<Map<String, dynamic>> _configExchange(Map<String, dynamic> req) async {
    return Map<String, dynamic>.from(jsonDecode(utf8.decode(
        await _secure('gh-cfg', utf8.encode(jsonEncode(req))))));
  }

  Future<void> disconnect() async {
    await _servicesReset?.cancel();
    _servicesReset = null;
    await _linkState?.cancel();
    _linkState = null;
    _pw = null;
    _sess?.wipe();
    _sess = null;
    _chars.clear();
    await _dev?.disconnect();
  }
}
