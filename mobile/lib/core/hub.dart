// Pilotflame client protocol (see protocol/specification.md).
//  * Noise IK session to the hub; hub static key pinned from the invite
//  * session leases: challenge/response, validity measured on a MONOTONIC clock
//    from the moment the challenge was sent -> a delaying relay can only shorten it
//  * pairwise end-to-end Noise IK sessions to other members, relayed by the hub
//  * fail closed: without a valid lease nothing is sent and peer keys are wiped
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:flutter/foundation.dart';

import '../crypto/noise.dart';
import 'direct.dart';
import 'mailbox.dart';
import 'links.dart';

const fHs1 = 0x01, fHs2 = 0x02, fData = 0x03, fErr = 0x7f;
const protocolVersion = 1;
const leaseTtlMaxMs = 15000;
final _hubPrologue = utf8.encode('Pilotflame/1');
final _p2pPrologue = utf8.encode('Pilotflame-P2P/1');

String b64u(List<int> b) => base64Url.encode(b).replaceAll('=', '');
Uint8List unb64u(String s) => base64Url.decode(s + '=' * ((4 - s.length % 4) % 4));
Uint8List randomBytes(int n) => Uint8List.fromList(List.generate(n, (_) => Random.secure().nextInt(256)));
bool bytesEq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// monotonic clock (not affected by wall-clock changes)
final Stopwatch _mono = Stopwatch()..start();
int monoMs() => _mono.elapsedMilliseconds;

Future<Uint8List> instanceIdFor(List<int> edPk) async =>
    Uint8List.fromList((await Sha256().hash([...utf8.encode('Pilotflame-Instance-v1'), ...edPk])).bytes.sublist(0, 16));

class Invite {
  final String addr, transport, name;
  final Uint8List inst, xPk, edPk;
  final Uint8List? tok;
  Invite({required this.addr, required this.transport, required this.inst, required this.xPk,
      required this.edPk, this.tok, this.name = ''});

  String toUri() => Uri(scheme: 'pilotflame', host: 'join', queryParameters: {
        'v': '1', 'a': addr, 'tr': transport, 'i': b64u(inst), 'x': b64u(xPk), 'ed': b64u(edPk), 'n': name,
        if (tok != null) 'tok': b64u(tok!),
      }).toString();

  static Future<Invite> parse(String uri) async {
    final u = Uri.parse(uri.trim());
    if (u.scheme != 'pilotflame' || u.host != 'join') throw const FormatException('Not a Pilotflame invite');
    final q = u.queryParameters;
    if (q['v'] != '1') throw const FormatException('This invite needs a newer app');
    if (!isSupportedAddress(q['a'] ?? '')) throw const FormatException('This invite uses an unsupported connection');
    final inv = Invite(addr: q['a']!, transport: linkKind(q['a']!), inst: unb64u(q['i']!), xPk: unb64u(q['x']!),
        edPk: unb64u(q['ed']!), tok: q['tok'] == null ? null : unb64u(q['tok']!), name: q['n'] ?? '');
    if (inv.inst.length != 16 || inv.xPk.length != 32 || inv.edPk.length != 32) {
      throw const FormatException('Invite is damaged');
    }
    if (!bytesEq(await instanceIdFor(inv.edPk), inv.inst)) {
      throw const FormatException('Invite is damaged');
    }
    return inv;
  }
}

/// verify an Ed25519 membership certificate issued by the hub
Future<String> verifyCert(String certB64, Uint8List inst, Uint8List edPk, Uint8List memberPk) async {
  final c = unb64u(certB64);
  if (c.length != 121 || utf8.decode(c.sublist(0, 4)) != 'GHC1') throw const FormatException('Invalid membership certificate');
  final ok = await Ed25519().verify(c.sublist(0, 57),
      signature: Signature(c.sublist(57), publicKey: SimplePublicKey(edPk, type: KeyPairType.ed25519)));
  if (!ok || !bytesEq(c.sublist(4, 20), inst) || !bytesEq(c.sublist(20, 52), memberPk)) {
    throw const FormatException('Membership certificate does not match');
  }
  return c[52] == 1 ? 'owner' : 'member';
}

class Lease {
  final Map<String, int> _pending = {};
  int validUntil = 0, lastSeq = 0, lastResponseSent = 0;

  String challenge() {
    final c = b64u(randomBytes(16));
    _pending[c] = monoMs();
    // Allow normal relay jitter, but keep only a bounded window of challenges.
    if (_pending.length > 6) _pending.remove(_pending.keys.first);
    return c;
  }

  bool accept(Map m, Uint8List boot) {
    final sent = _pending.remove(m['c']);
    if (sent == null) return false;
    if (!bytesEq(unb64u(m['boot'] ?? ''), boot)) return false;
    final seq = (m['seq'] as num?)?.toInt() ?? 0;
    if (seq <= lastSeq) return false;
    lastSeq = seq;
    lastResponseSent = sent;
    final ttl = min((m['ttl'] as num?)?.toInt() ?? 0, leaseTtlMaxMs);
    validUntil = max(validUntil, sent + ttl);
    return true;
  }

  bool get valid => monoMs() < validUntil;
  void expire() {
    validUntil = 0;
    lastSeq = lastResponseSent = 0;
    _pending.clear();
  }
}

class PeerSession {
  final Uint8List peerPk;
  final KeyPair25519 me;
  final List<int> prologue;
  HandshakeIK? hs;
  CipherState? tx, rx;
  final List<List<int>> outbox = [];
  PeerSession(this.me, this.peerPk, Uint8List inst) : prologue = [..._p2pPrologue, ...inst];

  bool get ready => tx != null;

  Future<Uint8List> start() async {
    hs = await HandshakeIK.create(initiator: true, prologue: prologue, s: me, rs: peerPk);
    return Uint8List.fromList([fHs1, protocolVersion, ...await hs!.writeMsg1(const [])]);
  }

  /// returns (reply frame, plaintext)
  Future<(Uint8List?, Uint8List?)> onFrame(Uint8List f) async {
    if (f.isEmpty) throw NoiseException('empty');
    if (f[0] == fHs1) {
      if (f.length < 2 || f[1] != protocolVersion) throw NoiseException('version');
      if (hs != null && _lt(me.pk, peerPk)) return (null, null); // simultaneous open
      hs = null;
      final r = await HandshakeIK.create(initiator: false, prologue: prologue, s: me);
      await r.readMsg1(f.sublist(2));
      if (!bytesEq(r.rs!, peerPk)) throw NoiseException('Contact key mismatch');
      final reply = Uint8List.fromList([fHs2, ...await r.writeMsg2(const [])]);
      final (t, x, _) = await r.split();
      tx = t;
      rx = x;
      return (reply, null);
    }
    if (f[0] == fHs2 && hs != null) {
      await hs!.readMsg2(f.sublist(1));
      final (t, x, _) = await hs!.split();
      tx = t;
      rx = x;
      hs = null;
      return (null, null);
    }
    if (f[0] == fData && rx != null) return (null, await rx!.decrypt(const [], f.sublist(1)));
    throw NoiseException('unexpected frame');
  }

  Future<Uint8List> seal(List<int> pt) async => Uint8List.fromList([fData, ...await tx!.encrypt(const [], pt)]);

  void wipe() {
    tx?.wipe();
    rx?.wipe();
    tx = rx = null;
    hs = null;
    outbox.clear();
  }

  static bool _lt(List<int> a, List<int> b) {
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
  }
}

class Member {
  final String id, name, role;
  final bool online;
  Member(this.id, this.name, this.role, this.online);
  Uint8List get pk => unb64u(id);
}

/// Own messages: sent = handed to the hub (or direct path), delivered = the
/// partner's app has it, read = the partner opened the chat (if they share
/// read receipts). Receipts travel inside the E2E peer session.
enum MsgState { sending, sent, delivered, read }

class ChatMessage {
  final String peerId, text, id;
  final bool mine;
  /// Send time as stated by the sender (own clock for own messages).
  final DateTime at;
  /// Sent while the contact was offline; waiting on the hub.
  bool queued;
  MsgState state;
  /// Incoming only: shown to the user.
  bool seen;
  ChatMessage(this.peerId, this.text, this.mine,
      {String? id, this.queued = false, DateTime? at, this.state = MsgState.sent, this.seen = false})
      : id = id ?? b64u(randomBytes(8)),
        at = at ?? DateTime.now();
}

/// Sender's timestamp (unix seconds); missing or implausible -> now.
DateTime senderTime(Object? ts) {
  final now = DateTime.now();
  if (ts is! num) return now;
  final t = DateTime.fromMillisecondsSinceEpoch(ts.toInt() * 1000);
  if (t.isAfter(now.add(const Duration(minutes: 5))) || t.isBefore(now.subtract(const Duration(days: 2)))) return now;
  return t;
}

int _nowTs() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

enum HubStatus { offline, connecting, online, leaseExpired }

typedef HubLinkFactory = Future<FrameLink> Function(String addr, String endpoint,
    List<int> inst, List<int> x, List<int> ed);

/// Each endpoint owns its Noise handshake. Only the first authenticated ESP
/// response wins; broker connectivity alone never means the server is online.
class _HubDial {
  final Invite inv;
  final KeyPair25519 me;
  final String addr, endpoint;
  final HubLinkFactory createLink;
  FrameLink? link;
  StreamSubscription<Uint8List>? _sub;
  HandshakeIK? _hs;
  CipherState? tx, rx;
  Map? hello;
  final _ready = Completer<void>();
  final _frames = StreamController<Uint8List>();
  Future<void> _chain = Future.value();
  bool _closed = false;
  _HubDial(this.inv, this.me, this.addr, this.endpoint, this.createLink);
  Stream<Uint8List> get frames => _frames.stream;

  Future<void> open() async {
    try {
      await Future.wait([_establish(), _ready.future], eagerError: true).timeout(
          Duration(seconds: linkKind(addr) == 'local' ? 3 : 12));
    } catch (_) {
      close();
      rethrow;
    }
  }

  Future<void> _establish() async {
    final l = await createLink(addr, endpoint, inv.inst, inv.xPk, inv.edPk);
    link = l;
    if (_closed) { unawaited(l.close()); return; }
    _sub = l.frames.listen((frame) {
      _chain = _chain.then((_) => _frame(frame)).catchError((Object e, StackTrace st) {
        if (!_ready.isCompleted) _ready.completeError(e, st);
        close();
      });
    }, onDone: close, onError: (Object e, StackTrace st) {
      if (!_ready.isCompleted) _ready.completeError(e, st);
      close();
    });
    await l.open();
    if (_closed) { unawaited(l.close()); return; }
    final hs = await HandshakeIK.create(initiator: true,
        prologue: [..._hubPrologue, ...inv.inst], s: me, rs: inv.xPk);
    if (_closed) return;
    _hs = hs;
    await l.send(Uint8List.fromList([fHs1, protocolVersion, ...await hs.writeMsg1(utf8.encode('{"v":1}'))]));
  }

  Future<void> _frame(Uint8List f) async {
    if (_closed || f.isEmpty) return;
    if (hello != null) { _frames.add(f); return; }
    final hs = _hs;
    if (f[0] != fHs2 || hs == null) throw NoiseException('Server-Handshake abgelehnt');
    final info = jsonDecode(utf8.decode(await hs.readMsg2(f.sublist(1)))) as Map;
    final (t, r, _) = await hs.split();
    if (_closed) { t.wipe(); r.wipe(); return; }
    tx = t;
    rx = r;
    if (!bytesEq(unb64u(info['inst']), inv.inst) || unb64u(info['boot']).length != 16) {
      throw NoiseException('Wrong hub');
    }
    hello = info;
    _hs = null;
    _ready.complete();
  }

  void close() {
    if (_closed) return;
    _closed = true;
    if (!_ready.isCompleted) _ready.completeError(StateError('Connection closed'));
    unawaited(_sub?.cancel());
    unawaited(link?.close().catchError((Object _) {}));
    tx?.wipe(); rx?.wipe();
    _hs = null;
    unawaited(_frames.close());
  }
}

/// One live connection to a Pilotflame server. Ephemeral chat: messages live in RAM only.
class HubConnection extends ChangeNotifier {
  final Invite inv;
  final KeyPair25519 me;
  final String myName;
  final HubLinkFactory _createLink;
  FrameLink? _ws;
  StreamSubscription? _sub;
  CipherState? _tx, _rx;
  _HubDial? _active;
  final Set<_HubDial> _dials = {};
  int _generation = 0;
  Future<void>? _connectFuture;
  int _lastLeaseAt = 0, _leaseStartedAt = 0;
  static const heartbeatInterval = Duration(seconds: 2);
  /// Every relay packet is padded to 4352 bytes in both directions. A phone
  /// hotspot uplink to a public broker manages only one every 1–5 s, so a 2 s
  /// heartbeat overloads it; 4 s still allows two misses within the timeout.
  static const relayHeartbeatInterval = Duration(seconds: 4);
  static const responseTimeout = Duration(seconds: 6);
  /// MQTT/Nostr round trips via a public broker (and a phone hotspot uplink)
  /// regularly take a few seconds; 6 s caused reconnect loops there.
  static const relayResponseTimeout = Duration(seconds: 12);
  int get _responseTimeoutMs =>
      (transportKind == 'local' ? responseTimeout : relayResponseTimeout).inMilliseconds;
  Uint8List? boot;
  final Lease lease = Lease();
  final Map<String, PeerSession> _peers = {};
  final List<Map> events = [];
  final Map<String, List<ChatMessage>> chats = {};
  List<Member> roster = [];
  String role = 'guest', serverName = '', lastError = '';
  String? ntfyUrl; // null until the first authenticated roster; empty = disabled
  HubStatus status = HubStatus.offline;
  Timer? _hb, _check;
  bool _closing = false;
  Future<void> _rxChain = Future.value();
  final _eventCtl = StreamController<Map>.broadcast();
  Stream<Map> get onEvent => _eventCtl.stream;

  /// Double communication release (Physical-Security add-on, section 5):
  /// lease valid AND app unlocked AND membership valid AND partner verified.
  final bool Function() appUnlocked;
  final bool Function(String peerId) isVerified;

  /// Local and tunnel endpoints compete; the first authenticated ESP wins.
  final List<String> addrs;
  String _cur = '';
  bool _connecting = false, _disposed = false;
  bool autoReconnect = true;
  Timer? _retry;
  /// connection diagnostics (RAM only, no content: transport, endpoint host, outcome)
  final List<String> connLog = [];
  void _log(String m) {
    final t = DateTime.now().toIso8601String().substring(11, 19);
    connLog.add('$t $m');
    if (connLog.length > 40) connLog.removeAt(0);
    // ignore: avoid_print
    print('GHCONN $t $m');
    if (!_disposed) notifyListeners();
  }

  /// Owner setting: keep the chat history in RAM across connection drops
  /// (it is still discarded when the app locks).
  bool Function() keepChats = () => false;

  /// Group rule set by the owner on the hub (announced in the roster):
  /// offline messages through the hub's RAM mailbox.
  bool mailboxAllowed = false;
  Future<List<String>> Function()? freshPrekeys;
  Uint8List? Function(String pub)? prekeySecret;
  Future<void> Function(String pub)? usePrekey;
  bool _prekeysSent = false;

  /// This phone's "new message" push topic (null/empty = off). The hub forgets
  /// it on reboot, so it is sent again with the first lease of each session.
  String? Function()? pushTarget;
  bool _pushSent = false;

  /// Tells the hub where to push (empty clears it). Returns the hub's answer.
  Future<Map> syncPush() {
    _pushSent = true;
    return request({'t': 'push', 'url': pushTarget?.call() ?? ''}, {'push_ok'});
  }

  /// Publishes fresh one-time prekeys while the hub allows offline messages.
  void uploadPrekeys() {
    if (status != HubStatus.online || role == 'guest' || !mailboxAllowed) return;
    final generation = _generation;
    unawaited(() async {
      try {
        final keys = freshPrekeys != null ? await freshPrekeys!() : const <String>[];
        if (generation != _generation) return;
        send({'t': 'prekeys', 'k': keys});
        _prekeysSent = true;
      } catch (e) {
        _log('mailbox: ${e.runtimeType}');
      }
    }());
  }

  /// Settings switch: try a direct UDP path to verified contacts.
  bool directAllowed = false;
  List<(String, int)> stunServers = defaultStunServers;
  DirectLink? _direct;
  bool isDirect(String peerId) => _direct?.isUp(peerId) ?? false;

  /// Direct packets pass only under the same conditions as hub traffic.
  bool _directOk(String peerId) =>
      directAllowed && checkLease() && appUnlocked() && role != 'guest' && isVerified(peerId) && canSend;

  DirectLink _directLink() => _direct ??= DirectLink(
        myId: b64u(me.pk),
        stunServers: stunServers,
        allowed: _directOk,
        log: _log,
        changed: notifyListeners,
        onChat: (from, msg) {
          if (!_directOk(from)) return;
          _incoming(from, msg, 'direct');
        },
      );

  HubConnection(this.inv, this.me, this.myName,
      {bool Function()? appUnlocked, bool Function(String)? isVerified, List<String>? addrs, HubLinkFactory? linkFactory})
      : _createLink = linkFactory ?? makeLink,
        appUnlocked = appUnlocked ?? (() => true),
        isVerified = isVerified ?? ((_) => false),
        addrs = List.of(addrs ?? [inv.addr]);

  String get myId => b64u(me.pk);
  String get transportKind => linkKind(_cur.isEmpty ? inv.addr : _cur);
  /// Endpoint of the active connection (may carry relay credentials).
  String get endpoint => _active?.endpoint ?? '';

  /// A relay URL with a user/password is a private (self-hosted) server;
  /// public brokers and Nostr relays take none.
  bool get privateRelay => transportKind != 'local' && (Uri.tryParse(endpoint)?.userInfo.isNotEmpty ?? false);

  String get transportLabel => switch (transportKind) {
        'local' => 'Local network',
        _ when privateRelay => 'Private relay',
        'nostr' => 'Public relay (Nostr)',
        _ => 'Public relay (MQTT)',
      };

  Future<void> connect() {
    if (_disposed) return Future.value();
    if (_connecting) return _connectFuture ?? Future.value();
    if (_active != null) return Future.value();
    _connecting = true;
    final generation = ++_generation;
    _connectFuture = _connect(generation);
    return _connectFuture!;
  }

  Future<void> reconnect() {
    close();
    return connect();
  }

  Future<void> _connect(int generation) async {
    _retry?.cancel();
    _closing = false;
    status = HubStatus.connecting;
    lastError = '';
    notifyListeners();
    final winner = Completer<_HubDial?>();
    final candidates = [for (final a in addrs.toSet())
      for (final ep in endpointsOf(a).toSet()) _HubDial(inv, me, a, ep, _createLink)];
    var remaining = candidates.length;
    if (remaining == 0) winner.complete(null);
    for (final dial in candidates) {
      _dials.add(dial);
      final host = Uri.tryParse(dial.endpoint)?.host ?? dial.endpoint;
      _log('trying ${linkKind(dial.addr)} $host');
      unawaited(() async {
        final sw = Stopwatch()..start();
        try {
          await dial.open();
          if (_disposed || generation != _generation || winner.isCompleted) {
            dial.close();
          } else {
            _log('connected ${linkKind(dial.addr)} $host (${sw.elapsedMilliseconds} ms)');
            winner.complete(dial);
          }
        } catch (e) {
          if (!_disposed && generation == _generation && !winner.isCompleted) {
            _log('failed ${linkKind(dial.addr)} $host: ${e.runtimeType}');
          }
        } finally {
          if (--remaining == 0 && !winner.isCompleted) winner.complete(null);
        }
      }());
    }
    final dial = await winner.future;
    if (_disposed || generation != _generation) return;
    _connecting = false;
    if (dial == null) {
      lastError = 'Hub unreachable. Is it on and unlocked?';
      close();
      return;
    }
    _active = dial;
    for (final other in _dials) { if (other != dial) other.close(); }
    _dials.clear();
    _ws = dial.link;
    _tx = dial.tx;
    _rx = dial.rx;
    _cur = dial.addr;
    final info = dial.hello!;
    boot = unb64u(info['boot']);
    role = info['st'] ?? 'guest';
    serverName = info['name'] ?? '';
    lastError = '';
    _sub = dial.frames.listen((d) {
      _rxChain = _rxChain.then((_) async {
        if (generation == _generation && !_disposed) await _onFrame(d);
      }).catchError((Object e) {
        if (generation == _generation && !_disposed) { lastError = '$e'; close(); }
      });
    }, onDone: () { if (generation == _generation) _setOffline(); },
       onError: (Object e) { if (generation == _generation) { lastError = '$e'; _setOffline(); } });
    _emit({'t': 'hello', ...info});
    _leaseStartedAt = monoMs();
    if (role != 'guest') { heartbeat(); send({'t': 'roster'}); }
    _hb = Timer.periodic(transportKind == 'local' ? heartbeatInterval : relayHeartbeatInterval, (_) => heartbeat());
    _check = Timer.periodic(const Duration(milliseconds: 250), (_) => checkLease());
  }

  Future<void> _onFrame(Uint8List f) async {
    if (f.isEmpty) return;
    if (f[0] == fData && _rx != null) {
      final rx = _rx!, generation = _generation;
      final m = jsonDecode(utf8.decode(await rx.decrypt(const [], f.sublist(1)))) as Map;
      if (generation == _generation && identical(rx, _rx)) await _onMsg(m);
      return;
    }
    if (f[0] == fErr) {
      _emit({'t': 'link_err', 'code': f.length > 1 ? f[1] : 0});
      return;
    }
    throw NoiseException('unexpected frame');
  }

  void _emit(Map m) {
    events.add(m);
    if (events.length > 200) events.removeAt(0);
    _eventCtl.add(m);
    notifyListeners();
  }

  Future<void> _onMsg(Map m) async {
    switch (m['t']) {
      case 'lease':
        if (lease.accept(m, boot!) && lease.valid) {
          _lastLeaseAt = lease.lastResponseSent;
          status = HubStatus.online;
          lastError = '';
          if (!_prekeysSent) uploadPrekeys();
          if (!_pushSent && role != 'guest' && (pushTarget?.call() ?? '').isNotEmpty) {
            unawaited(syncPush().then((_) {}, onError: (_) {}));
          }
        }
      case 'mbox':
        await _onMail(m);
      case 'roster':
        ntfyUrl = m['ntfy'] as String? ?? '';
        final mbox = m['mbox'] == true;
        if (mbox != mailboxAllowed) {
          mailboxAllowed = mbox;
          _prekeysSent = false; // the hub dropped old prekeys when it turned this off
          if (mbox) uploadPrekeys();
        }
        roster = [for (final e in (m['m'] as List)) Member(e['id'], e['n'], e['r'], e['on'] == true)];
        // partner offline (or membership ended) -> its session keys and direct
        // path go away. A returning app has fresh peer state, so old keys would
        // make our frames undecryptable; offline also routes to the mailbox.
        // The hub reports a reconnect as offline first (old session closed).
        final ids = roster.where((r) => r.online).map((r) => r.id).toSet();
        _peers.removeWhere((id, p) {
          if (ids.contains(id)) return false;
          p.wipe();
          _direct?.drop(id);
          return true;
        });
        for (final r in roster.where((r) => r.online)) { _flushRcpt(r.id); }
      case 'joined':
        final generation = _generation;
        final verifiedRole = await verifyCert(m['cert'], inv.inst, inv.edPk, me.pk);
        if (generation != _generation) return;
        role = verifiedRole;
        _leaseStartedAt = monoMs();
        heartbeat();
        send({'t': 'roster'});
      case 'fwd':
        await _onFwd(m);
      case 'rekey':
        // a member was revoked / owner replaced: discard every peer session
        _dropPeers();
      case 'bye':
        autoReconnect = false;
        lastError = m['why'] == 'revoked' ? 'You were removed from this group' : 'Connection closed';
        close();
    }
    _emit(m);
  }

  /// all outgoing operations run strictly in order (nonce order == wire order)
  Future<void> _txChain = Future.value();
  Future<T> _serial<T>(Future<T> Function() fn) {
    final c = Completer<T>();
    _txChain = _txChain.then((_) async {
      try {
        c.complete(await fn());
      } catch (e, st) {
        c.completeError(e, st);
      }
    });
    return c.future;
  }

  Future<void> _sendNow(Map obj) async {
    if (_tx == null || _ws == null) return;
    final tx = _tx!, ws = _ws!;
    final frame = Uint8List.fromList([fData, ...await tx.encrypt(const [], utf8.encode(jsonEncode(obj)))]);
    if (identical(tx, _tx) && identical(ws, _ws)) await ws.send(frame);
  }

  void send(Map obj) {
    final generation = _generation;
    unawaited(_serial(() async {
      if (generation == _generation) await _sendNow(obj);
    }).catchError((Object e) {
      if (generation == _generation && !_disposed) { lastError = '$e'; close(); }
    }));
  }

  /// send and wait for the first reply of the given types
  Future<Map> request(Map obj, Set<String> replies, {Duration timeout = const Duration(seconds: 10)}) async {
    final f = onEvent.firstWhere((e) => replies.contains(e['t']) || e['t'] == 'err' || e['t'] == 'disconnected').timeout(timeout);
    send(obj);
    return f;
  }

  Future<Map> waitHello() => status == HubStatus.offline
      ? Future.error(StateError(lastError.isEmpty ? 'Server offline' : lastError))
      : events.any((e) => e['t'] == 'hello')
      ? Future.value(events.firstWhere((e) => e['t'] == 'hello'))
      : onEvent.firstWhere((e) => e['t'] == 'hello').timeout(const Duration(seconds: 10));

  void heartbeat() {
    if (_tx != null && role != 'guest') send({'t': 'lease', 'c': lease.challenge()});
  }

  /// Fail closed. Also called on app resume.
  bool checkLease() {
    final lastResponse = _lastLeaseAt == 0 ? _leaseStartedAt : _lastLeaseAt;
    final responsive = _active != null && monoMs() - lastResponse < _responseTimeoutMs;
    if (lease.valid && responsive) return true;
    if (status == HubStatus.online || (_active != null && role != 'guest' && !responsive)) {
      // ESP32 gone (power loss, network): fail closed, discard ephemeral state,
      // show offline and keep trying to reconnect
      lastError = 'Hub stopped responding';
      _log('no answer for ${_responseTimeoutMs ~/ 1000} s, reconnecting');
      _closing = false;
      _setOffline();
    }
    return false;
  }

  bool get canSend => status == HubStatus.online && lease.valid &&
      monoMs() - _lastLeaseAt < _responseTimeoutMs && _tx != null && appUnlocked() && role != 'guest';

  /// all four conditions for one partner
  bool canTalkTo(String peerId) => canSend && isVerified(peerId) && roster.any((m) => m.id == peerId);

  void _dropPeers() {
    for (final p in _peers.values) {
      p.wipe();
    }
    _peers.clear();
    _direct?.close(); // a direct path never outlives its peer session
    _direct = null;
  }

  PeerSession _peer(String id) => _peers.putIfAbsent(id, () => PeerSession(me, unb64u(id), inv.inst));

  Future<void> sendChat(String peerId, String text) {
    final generation = _generation;
    final peer = roster.where((r) => r.id == peerId).firstOrNull;
    if (peer != null && !peer.online && !isDirect(peerId)) return _sendMail(peerId, peer.name, text);
    return _serial(() async {
      if (generation != _generation) throw StateError('Connection closed');
      await _sendChat(peerId, text);
    });
  }

  Future<void> _sendChat(String peerId, String text) async {
    if (!checkLease()) throw StateError('Hub offline');
    if (!appUnlocked()) throw StateError('App is locked');
    if (role == 'guest') throw StateError('Not a member');
    if (!isVerified(peerId)) throw StateError('Verify this contact first');
    final generation = _generation;
    final msgId = b64u(randomBytes(8));
    final ts = _nowTs();
    final body = utf8.encode(jsonEncode({'t': 'chat', 'id': msgId, 'body': text, 'ts': ts}));
    final msg = ChatMessage(peerId, text, true, id: msgId, state: MsgState.sending,
        at: DateTime.fromMillisecondsSinceEpoch(ts * 1000));
    final p = _peer(peerId);
    if (p.ready && _directOk(peerId) && !(_direct?.offered(peerId) ?? false)) await _offerDirect(peerId, p);
    if (p.ready && isDirect(peerId) && _directOk(peerId)) {
      // Direct first; if the peer does not ack within 2 s, relay via the hub.
      final direct = _direct!;
      final sw = Stopwatch()..start();
      unawaited(direct.sendChat(peerId, msgId, text, ts: ts).then((ok) {
        if (ok) {
          _log('msg → direct, acked in ${sw.elapsedMilliseconds} ms');
          _advance(msg, MsgState.delivered);
        }
        if (ok || generation != _generation) return;
        _log('msg → hub (no direct ack within 2 s)');
        unawaited(_serial(() async {
          if (generation == _generation && p.ready && canSend) await _fwd(peerId, await p.seal(body));
        }).catchError((Object _) {}));
      }));
    } else if (p.ready) {
      await _fwd(peerId, await p.seal(body));
      _log('msg → hub');
    } else {
      _log('msg → hub (after key exchange)');
      p.outbox.add(body);
      if (p.hs == null) await _fwd(peerId, await p.start());
    }
    if (generation != _generation || !canSend) throw StateError('Connection closed');
    _advance(msg, MsgState.sent);
    (chats[peerId] ??= []).add(msg);
    notifyListeners();
  }

  /// Contact offline: take one of its prekeys, seal to it and its identity key,
  /// and leave the ciphertext in the hub's RAM mailbox.
  Future<void> _sendMail(String peerId, String name, String text) async {
    if (!checkLease()) throw StateError('Hub offline');
    if (!appUnlocked()) throw StateError('App is locked');
    if (role == 'guest') throw StateError('Not a member');
    if (!isVerified(peerId)) throw StateError('Verify this contact first');
    if (!mailboxAllowed) throw StateError('$name is offline. Offline messages are turned off for this hub.');
    final msgId = b64u(randomBytes(8));
    final ts = _nowTs();
    final body = utf8.encode(jsonEncode({'t': 'chat', 'id': msgId, 'body': text, 'ts': ts}));
    if (body.length > 1000) throw StateError('Message too long to send while $name is offline');
    final pk = await request({'t': 'prekey', 'for': peerId}, {'prekey'});
    if (pk['t'] != 'prekey' || pk['k'] == null) {
      throw StateError("$name is offline and can't receive offline messages right now.");
    }
    final blob = await sealMail(inst: inv.inst, me: me, ikR: unb64u(peerId), pkR: unb64u(pk['k']), plaintext: body);
    final r = await request({'t': 'mbox', 'to': peerId, 'd': b64u(blob)}, {'mbox_ok'});
    if (r['t'] != 'mbox_ok') {
      throw StateError(r['e'] == 'mbox_full' ? 'Hub mailbox is full. Try again later.' : 'Could not leave the message');
    }
    _log(r['queued'] == true ? 'msg → mailbox (queued)' : 'msg → mailbox (delivered)');
    (chats[peerId] ??= []).add(ChatMessage(peerId, text, true, id: msgId, queued: r['queued'] == true,
        at: DateTime.fromMillisecondsSinceEpoch(ts * 1000)));
    notifyListeners();
  }

  Future<void> _onMail(Map m) async {
    final from = m['from'] as String?, d = m['d'] as String?;
    if (from == null || d == null || !isVerified(from) || !appUnlocked()) return; // unverified: dropped unread
    try {
      final blob = unb64u(d);
      final pub = b64u(mailPrekey(blob));
      final sk = prekeySecret?.call(pub);
      if (sk == null) {
        _log('mailbox: unknown prekey, message dropped');
        return;
      }
      final pt = await openMail(inst: inv.inst, me: me, ikS: unb64u(from), prekeySk: sk, blob: blob);
      sk.fillRange(0, sk.length, 0);
      await usePrekey?.call(pub);
      final msg = jsonDecode(utf8.decode(pt)) as Map;
      if (msg['t'] != 'chat') return;
      _incoming(from, msg, 'mailbox');
    } catch (e) {
      _log('mailbox: ${e is MailboxException ? e.msg : e.runtimeType}');
    }
  }

  /// Settings switch: tell partners when their messages were read.
  /// Delivery receipts are always sent (they reveal nothing beyond presence).
  bool readReceipts = true;
  final Map<String, Map<String, String>> _rcpt = {}; // peer -> msg id -> 'd' | 'r'

  void _advance(ChatMessage m, MsgState s) {
    if (s.index <= m.state.index) return;
    m.state = s;
    if (s.index >= MsgState.delivered.index) m.queued = false;
    notifyListeners();
  }

  /// Incoming chat from any path (hub, direct, mailbox). The same message can
  /// arrive twice (direct ack lost -> hub fallback): shown once, acked again.
  void _incoming(String from, Map msg, String via) {
    final id = msg['id'] is String ? msg['id'] as String : null;
    if (id != null) _queueRcpt(from, id, 'd');
    final list = chats[from] ??= [];
    if (id != null && list.any((c) => !c.mine && c.id == id)) return;
    _log('msg ← $via');
    list.add(ChatMessage(from, '${msg['body']}', false, id: id, at: senderTime(msg['ts'])));
    notifyListeners();
  }

  void _onRcpt(String from, Map msg) {
    final mine = {for (final c in chats[from] ?? const <ChatMessage>[]) if (c.mine) c.id: c};
    for (final id in (msg['d'] as List? ?? const [])) {
      if (mine[id] case final m?) _advance(m, MsgState.delivered);
    }
    for (final id in (msg['r'] as List? ?? const [])) {
      if (mine[id] case final m?) _advance(m, MsgState.read);
    }
  }

  /// The chat with [peerId] is on screen: its messages count as read.
  void markRead(String peerId) {
    var changed = false;
    for (final c in chats[peerId] ?? const <ChatMessage>[]) {
      if (c.mine || c.seen) continue;
      c.seen = true;
      changed = true;
      if (readReceipts) _queueRcpt(peerId, c.id, 'r');
    }
    if (changed) notifyListeners();
  }

  bool hasUnread(String peerId) => chats[peerId]?.any((c) => !c.mine && !c.seen) ?? false;

  void _queueRcpt(String peer, String id, String s) {
    final m = _rcpt[peer] ??= {};
    if (m[id] == 'r') return;
    m[id] = s;
    if (m.length > 200) m.remove(m.keys.first);
    _flushRcpt(peer);
  }

  /// Receipts wait until the partner is online, then go through the E2E session.
  void _flushRcpt(String peer) {
    final m = _rcpt[peer];
    if (m == null || m.isEmpty || !canSend || !isVerified(peer)) return;
    if (!roster.any((r) => r.id == peer && r.online)) return;
    _rcpt.remove(peer);
    final generation = _generation;
    final body = utf8.encode(jsonEncode({
      't': 'rcpt',
      'd': [for (final e in m.entries) if (e.value == 'd') e.key],
      'r': [for (final e in m.entries) if (e.value == 'r') e.key],
    }));
    unawaited(_serial(() async {
      if (generation != _generation) return;
      final p = _peer(peer);
      if (p.ready) {
        await _fwd(peer, await p.seal(body));
      } else {
        p.outbox.add(body);
        if (p.hs == null) await _fwd(peer, await p.start());
      }
    }).catchError((Object _) {}));
  }

  /// called from within serialized operations only
  Future<void> _fwd(String to, Uint8List frame) => _sendNow({'t': 'fwd', 'to': to, 'k': 'p2p', 'd': b64u(frame)});

  Future<void> _onFwd(Map m) {
    final generation = _generation;
    return _serial(() async {
      if (generation == _generation) await _onFwdSerial(m);
    });
  }

  Future<void> _onFwdSerial(Map m) async {
    if (!checkLease() || !appUnlocked() || role == 'guest') return; // no receive without release
    final generation = _generation;
    final from = m['from'] as String;
    if (!isVerified(from)) return; // unverified identity: no handshake, nothing displayed
    final p = _peer(from);
    try {
      final (reply, pt) = await p.onFrame(unb64u(m['d']));
      if (reply != null) await _fwd(from, reply);
      if (p.ready) {
        while (p.outbox.isNotEmpty) {
          await _fwd(from, await p.seal(p.outbox.removeAt(0)));
        }
        // offer a direct path once per peer session (addresses stay inside the E2E session);
        // also covers sessions that existed before the setting was turned on
        if (_directOk(from) && !(_direct?.offered(from) ?? false)) await _offerDirect(from, p);
      }
      if (generation != _generation || !canSend) return;
      if (pt != null) {
        final msg = jsonDecode(utf8.decode(pt));
        if (msg['t'] == 'chat') _incoming(from, msg as Map, 'hub');
        if (msg['t'] == 'rcpt') _onRcpt(from, msg as Map);
        if (msg['t'] == 'direct' && _directOk(from)) {
          final d = _directLink();
          _log('direct: offer received');
          await d.onOffer(from, msg as Map);
          if (!d.offered(from)) await _offerDirect(from, p);
        }
      }
    } on NoiseException {
      p.wipe();
      _peers.remove(from);
      _direct?.drop(from);
    }
  }

  /// Gathers addresses (STUN can take seconds) outside the ordered send chain,
  /// then sends the offer through it. Never blocks heartbeats.
  Future<void> _offerDirect(String peerId, PeerSession p) async {
    final generation = _generation;
    final d = _directLink();
    if (d.offered(peerId) || _offering.contains(peerId)) return;
    _offering.add(peerId);
    unawaited(() async {
      try {
        final offer = await d.offer(peerId);
        await _serial(() async {
          if (generation != _generation || !p.ready || !_directOk(peerId)) return;
          await _fwd(peerId, await p.seal(utf8.encode(jsonEncode(offer))));
          _log('direct: offer sent');
        });
      } catch (e) {
        _log('direct: ${e.runtimeType}');
      } finally {
        _offering.remove(peerId);
      }
    }());
  }
  final Set<String> _offering = {};

  void _setOffline() {
    if (_closing) return;
    _log('disconnected');
    close();
  }

  void close() {
    final hadSession = _active != null || _connecting;
    _closing = true;
    ++_generation;
    _connecting = false;
    _hb?.cancel();
    _check?.cancel();
    _retry?.cancel();
    lease.expire();
    _prekeysSent = false;
    _pushSent = false;
    _lastLeaseAt = _leaseStartedAt = 0;
    _dropPeers();
    if (!keepChats()) chats.clear();
    roster = [];
    events.clear();
    _tx?.wipe();
    _rx?.wipe();
    _tx = _rx = null;
    unawaited(_sub?.cancel());
    _sub = null;
    _active?.close();
    _active = null;
    for (final dial in _dials) { dial.close(); }
    _dials.clear();
    _ws = null;
    status = HubStatus.offline;
    if (!_disposed) {
      if (hadSession) _eventCtl.add({'t': 'disconnected', 'e': lastError});
      notifyListeners();
    }
    if (autoReconnect && !_disposed) _retry = Timer(const Duration(seconds: 2), connect);
  }

  /// Ephemeral chat: discard all message history (session end / lease expiry)
  void wipeChats() {
    chats.clear();
    notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _retry?.cancel();
    close();
    _eventCtl.close();
    super.dispose();
  }
}
