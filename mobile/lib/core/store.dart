// Server profiles (incl. client identity keys, owner unlock secrets) are
// encrypted with the app master key (AES-256-GCM) and the ciphertext is kept
// in the Keychain ("this device only": no iCloud sync, no device migration).
// Chat messages are never stored (ephemeral chat is the mandatory default).
import 'dart:async';
import 'dart:convert';

import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../crypto/noise.dart';
import 'hub.dart';
import 'keyguard.dart';
import 'links.dart';
import 'selfhost.dart';

class ServerProfile {
  String name;
  final String addr, transport, inst, x, ed, sk;
  String role;
  bool setupPending;
  String? remote; // optional worldwide address: mqtt:<brokers> | nostr:<relays> (JSON key 'gw')
  String? ownerSecret; // owner only: half of the device vault key (never leaves the phone)
  String? unlockPk; // owner only: device unlock key
  String? ntfyUrl; // cached subscription endpoint; publish token stays on the hub
  /// This phone's own ntfy topic for "new message" pushes (null = off). The hub
  /// keeps it in RAM and posts a fixed text to it: no sender, no content.
  String? msgPush;
  /// Wall-clock ms when this phone last had a working session with the hub.
  /// Drives the "offline since" warning; gone with the profile.
  int? lastOnline;
  final List<Map<String, dynamic>> prekeys; // offline messages: {pk, sk, at} one-time keys
  final Set<String> verified; // peer keys verified in person
  final Map<String, String> knownKeys; // display name -> key (key-change warning)

  ServerProfile({required this.name, required this.addr, required this.transport, required this.inst,
      required this.x, required this.ed, required this.sk, this.role = 'member', this.setupPending = false, this.remote, this.ownerSecret,
      this.unlockPk, this.ntfyUrl, this.msgPush, this.lastOnline, Set<String>? verified, Map<String, String>? knownKeys,
      List<Map<String, dynamic>>? prekeys})
      : prekeys = prekeys ?? [],
        verified = verified ?? {},
        knownKeys = knownKeys ?? {};

  Map<String, dynamic> toJson() => {'name': name, 'addr': addr, 'tr': transport, 'inst': inst, 'x': x, 'ed': ed,
        'sk': sk, 'role': role, 'setup_pending': setupPending, 'gw': remote, 'os': ownerSecret, 'unl': unlockPk, 'verified': verified.toList(),
        'known': knownKeys, 'ntfy': ntfyUrl, 'prekeys': prekeys, 'seen': lastOnline, 'mpush': msgPush};

  factory ServerProfile.fromJson(Map j) => ServerProfile(name: j['name'], addr: j['addr'], transport: j['tr'],
      inst: j['inst'], x: j['x'], ed: j['ed'], sk: j['sk'], role: j['role'] ?? 'member', setupPending: j['setup_pending'] == true,
      // only addresses this app version can use
      remote: j['gw'] is String && isSupportedAddress(j['gw']) ? j['gw'] : null,
      ownerSecret: j['os'], unlockPk: j['unl'], verified: {...(j['verified'] as List? ?? []).cast<String>()},
      knownKeys: Map<String, String>.from(j['known'] ?? {}), ntfyUrl: j['ntfy'],
      lastOnline: (j['seen'] as num?)?.toInt(), msgPush: j['mpush'] as String?,
      prekeys: [for (final e in (j['prekeys'] as List? ?? const [])) Map<String, dynamic>.from(e as Map)]);

  Invite inviteFor(String a) => Invite(addr: a, transport: linkKind(a),
      inst: unb64u(inst), xPk: unb64u(x), edPk: unb64u(ed), name: name);
  Invite get invite => inviteFor(addr);
  List<String> get addresses => [addr, if (remote != null && remote != addr) remote!];
  String get shortId => unb64u(inst).sublist(0, 2).map((b) => b.toRadixString(16).padLeft(2, '0')).join().toUpperCase();
  Future<KeyPair25519> keyPair() => KeyPair25519.fromSeed(unb64u(sk));
}

class Store extends ChangeNotifier {
  static const _key = 'pilotflame.servers.v2';
  static const _prefsKey = 'pilotflame.prefs.v1';
  static const _ss = FlutterSecureStorage(
      iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device, synchronizable: false));
  final AppLock lock;
  final _gcm = AesGcm.with256bits();
  List<ServerProfile> servers = [];

  /// Keep chats when the connection drops (until the app locks). Off by default.
  bool keepChats = false;

  /// Exchange messages directly phone to phone (UDP) when both sides allow it.
  /// The hub still has to grant a valid lease; it only stops relaying the text.
  bool directPath = false;

  Future<void> _savePrefs() =>
      _ss.write(key: _prefsKey, value: jsonEncode({'keep_chats': keepChats, 'direct': directPath,
          'read_receipts': readReceipts, 'vanish_after_min': vanishAfterMinutes, if (selfHost != null) 'server': selfHost!.code}));

  Future<void> setKeepChats(bool v) async {
    keepChats = v;
    await _savePrefs();
    notifyListeners();
  }

  /// Minutes without the hub before the app suggests vanishing it
  /// (kill switch warning). 0 = never suggest.
  int vanishAfterMinutes = 60;
  static const vanishAfterMax = 7 * 24 * 60;

  Duration? get vanishSuggestAfter =>
      vanishAfterMinutes <= 0 ? null : Duration(minutes: vanishAfterMinutes);

  Future<void> setVanishAfterMinutes(int v) async {
    vanishAfterMinutes = v.clamp(0, vanishAfterMax);
    await _savePrefs();
    notifyListeners();
  }

  /// True when the hub has been gone long enough to offer "Vanish this hub".
  bool suggestVanish(Duration? offline) {
    final after = vanishSuggestAfter;
    return after != null && offline != null && offline >= after;
  }

  /// Own server for MQTT, STUN and ntfy (one code, see server/).
  SelfHost? selfHost;

  Future<void> setSelfHost(SelfHost? v) async {
    selfHost = v;
    await _savePrefs();
    notifyListeners();
  }

  /// Tell partners when their messages were read (delivery receipts always on).
  bool readReceipts = true;

  Future<void> setReadReceipts(bool v) async {
    readReceipts = v;
    await _savePrefs();
    for (final c in live.values) { c.readReceipts = v; }
    notifyListeners();
  }

  /// New one-time prekeys for [p]; private halves are stored encrypted with
  /// the profile. Older unused keys are kept a while for messages in flight.
  Future<List<String>> _freshPrekeys(ServerProfile p) async {
    final out = <String>[];
    for (var i = 0; i < 5; i++) {
      final kp = await KeyPair25519.generate();
      p.prekeys.add({'pk': b64u(kp.pk), 'sk': b64u(kp.sk), 'at': DateTime.now().millisecondsSinceEpoch});
      out.add(b64u(kp.pk));
    }
    if (p.prekeys.length > 25) p.prekeys.removeRange(0, p.prekeys.length - 25);
    await save();
    return out;
  }

  Future<void> setDirectPath(bool v) async {
    directPath = v;
    await _savePrefs();
    for (final c in live.values) { c.directAllowed = v; }
    notifyListeners();
  }
  final Map<String, HubConnection> live = {};

  Store(this.lock) {
    lock.onLock(_onLock);
  }

  /// decrypt profiles with the master key (after app unlock)
  Future<void> load() async {
    final mk = lock.masterKey;
    if (mk == null) return;
    final prefs = await _ss.read(key: _prefsKey);
    final pm = prefs == null ? const {} : jsonDecode(prefs) as Map;
    keepChats = pm['keep_chats'] == true;
    directPath = pm['direct'] == true;
    readReceipts = pm['read_receipts'] != false;
    final va = pm['vanish_after_min'];
    vanishAfterMinutes = va is num ? va.toInt().clamp(0, vanishAfterMax) : 60;
    try {
      selfHost = pm['server'] is String ? SelfHost.parse(pm['server']) : null;
    } catch (_) {
      selfHost = null;
    }
    final raw = await _ss.read(key: _key);
    servers = [];
    if (raw != null) {
      final b = base64.decode(raw);
      final box = SecretBox(b.sublist(12, b.length - 16), nonce: b.sublist(0, 12), mac: Mac(b.sublist(b.length - 16)));
      final pt = await _gcm.decrypt(box, secretKey: SecretKey(mk), aad: utf8.encode(_key));
      servers = [for (final j in jsonDecode(utf8.decode(pt)) as List) ServerProfile.fromJson(j)];
    }
    notifyListeners();
  }

  Future<void> save() async {
    final mk = lock.masterKey;
    if (mk == null) throw StateError('App is locked');
    final pt = utf8.encode(jsonEncode([for (final s in servers) s.toJson()]));
    final box = await _gcm.encrypt(pt, secretKey: SecretKey(mk), nonce: randomBytes(12), aad: utf8.encode(_key));
    await _ss.write(key: _key, value: base64.encode(Uint8List.fromList([...box.nonce, ...box.cipherText, ...box.mac.bytes])));
    notifyListeners();
  }

  Future<void> add(ServerProfile p) async {
    // a new/replaced profile (new key, new addresses) must never reuse an old live connection
    live.remove(p.inst)?.dispose();
    servers.removeWhere((s) => s.inst == p.inst);
    servers.add(p);
    await save();
  }

  /// Forget a hub completely on this phone (chats, keys, verified contacts,
  /// prekeys), even when "keep chats" is on.
  Future<void> remove(ServerProfile p) async {
    final c = live.remove(p.inst);
    c?.wipeChats();
    c?.dispose();
    servers.removeWhere((s) => s.inst == p.inst);
    await save();
  }

  /// How long the hub has been unreachable from this phone; null while online
  /// or when it was never online here.
  Duration? offlineFor(ServerProfile p) {
    final seen = p.lastOnline;
    if (seen == null || live[p.inst]?.status == HubStatus.online) return null;
    final d = DateTime.now().difference(DateTime.fromMillisecondsSinceEpoch(seen));
    return d.isNegative ? Duration.zero : d;
  }

  /// Remember when the hub was last reachable: on every change into or out of
  /// "online", and at most every 5 minutes while it stays online.
  void _trackOnline(ServerProfile p, HubConnection c) {
    var wasOnline = false;
    var savedAt = 0;
    c.addListener(() {
      final online = c.status == HubStatus.online;
      if (!online && !wasOnline) return;
      final now = DateTime.now().millisecondsSinceEpoch;
      p.lastOnline = now;
      final changed = online != wasOnline;
      wasOnline = online;
      if ((changed || now - savedAt > 5 * 60 * 1000) && lock.isUnlocked && servers.contains(p)) {
        savedAt = now;
        unawaited(save().catchError((Object _) {}));
      }
    });
  }


  /// One connection per server; servers never share state with each other.
  /// Returns immediately; connecting (and reconnecting) runs in the background.
  Future<HubConnection> connection(ServerProfile p) async {
    if (!lock.isUnlocked) throw StateError('App is locked');
    final existing = live[p.inst];
    if (existing != null) {
      if (existing.status == HubStatus.offline) existing.connect();
      return existing;
    }
    final key = await p.keyPair();
    if (!lock.isUnlocked) throw StateError('App is locked');
    // Key derivation is asynchronous: another screen may have created it meanwhile.
    if (live[p.inst] case final existing?) return existing;
    final c = HubConnection(p.invite, key, 'ich',
        // double release: lease (hub) + app unlocked + verified partner
        appUnlocked: () => lock.isUnlocked, isVerified: (id) => p.verified.contains(id), addrs: p.addresses);
    c.keepChats = () => keepChats;
    c.directAllowed = directPath;
    c.readReceipts = readReceipts;
    c.freshPrekeys = () => _freshPrekeys(p);
    c.pushTarget = () => p.msgPush;
    c.prekeySecret = (pub) {
      final e = p.prekeys.where((k) => k['pk'] == pub).firstOrNull;
      return e == null ? null : unb64u(e['sk'] as String);
    };
    c.usePrekey = (pub) async {
      p.prekeys.removeWhere((k) => k['pk'] == pub); // one-time: forward secrecy
      await save();
    };
    live[p.inst] = c;
    _trackOnline(p, c);
    c.connect();
    return c;
  }

  /// App lock: drop every connection, peer key and chat (ephemeral chat), forget profiles in RAM
  void _onLock() {
    for (final c in live.values) {
      c.wipeChats();
      c.dispose();
    }
    live.clear();
    servers = [];
    notifyListeners();
  }

  void onResume() {
    for (final c in live.values) {
      if (!c.checkLease() && !keepChats) c.wipeChats();
    }
  }
}
