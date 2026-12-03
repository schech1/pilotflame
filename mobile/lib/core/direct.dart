// Optional direct phone-to-phone path (UDP hole punching).
//
// The hub stays in charge: candidates are exchanged inside the end-to-end
// encrypted peer session that the hub relays, and the caller only lets
// packets through while the hub lease is valid. If the hub disappears or a
// member is removed, the direct path is torn down with the peer session.
//
// Packet: 'G' | type | counter(8, BE) | ChaCha20-Poly1305(body), AD = first 10 bytes.
// Nonce: direction(4) | counter(8). One key per peer pair, derived from two
// random values both sides exchanged inside the peer session.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' hide CipherState;

const _magic = 0x47;
const _tProbe = 1, _tProbeAck = 2, _tData = 3, _tAck = 4, _tKeepalive = 5;
const defaultStunServers = [('stun.l.google.com', 19302), ('stun.cloudflare.com', 3478)];

class _Peer {
  final String id;
  final bool lowSide; // direction byte; the side with the smaller key is "low"
  Uint8List? myRand, theirRand;
  List<(InternetAddress, int)> candidates = [];
  SecretKey? key;
  (InternetAddress, int)? addr; // confirmed path
  int txCounter = 0, rxHighest = -1, rxWindow = 0;
  DateTime lastRx = DateTime.fromMillisecondsSinceEpoch(0);
  Timer? probing;
  _Peer(this.id, this.lowSide);
  bool get up => addr != null && DateTime.now().difference(lastRx) < const Duration(seconds: 15);
}

class DirectLink {
  final bool Function(String peerId) allowed; // lease valid + verified + app unlocked
  /// [msg]: {id, body, ts}
  final void Function(String peerId, Map msg) onChat;
  final void Function(String line) log;
  final void Function() changed;
  final String myId;
  final bool useStun, includeLoopback; // tests: no network, loopback candidates
  final List<(String, int)> stunServers;
  final _aead = Chacha20.poly1305Aead();
  final _peers = <String, _Peer>{};
  final _pendingAcks = <String, Completer<bool>>{};
  RawDatagramSocket? _sock;
  Timer? _keepalive;
  List<String> _myCandidates = [];
  bool _closed = false;

  DirectLink({required this.myId, required this.allowed, required this.onChat, required this.log, required this.changed,
      this.useStun = true, this.includeLoopback = false, this.stunServers = defaultStunServers});

  bool isUp(String peerId) => _peers[peerId]?.up ?? false;

  /// Our offer: own random value plus reachable addresses (public via STUN, LAN).
  Future<Map<String, dynamic>> offer(String peerId) async {
    await _ensureSocket();
    final p = _peer(peerId);
    p.myRand ??= _rand(32);
    await _maybeKey(p);
    return {'t': 'direct', 'r': base64Url.encode(p.myRand!), 'c': _myCandidates};
  }

  bool offered(String peerId) => _peers[peerId]?.myRand != null;

  /// Peer's offer arrived (inside the encrypted peer session).
  Future<void> onOffer(String peerId, Map msg) async {
    if (_closed) return;
    await _ensureSocket();
    final p = _peer(peerId);
    p.theirRand = Uint8List.fromList(base64Url.decode(msg['r'] as String));
    p.candidates = [
      for (final c in (msg['c'] as List? ?? const []).cast<String>().take(8))
        if (_parse(c) case final a?) a,
    ];
    await _maybeKey(p);
  }

  Future<void> _maybeKey(_Peer p) async {
    if (p.myRand == null || p.theirRand == null || p.key != null) return;
    final lo = p.lowSide ? p.myRand! : p.theirRand!, hi = p.lowSide ? p.theirRand! : p.myRand!;
    final h = await Sha256().hash([...utf8.encode('GH-DIRECT-1'), ...lo, ...hi]);
    p.key = SecretKey(h.bytes);
    _startProbing(p);
  }

  void _startProbing(_Peer p) {
    p.probing?.cancel();
    var n = 0;
    p.probing = Timer.periodic(const Duration(milliseconds: 400), (t) {
      if (_closed || p.addr != null || ++n > 40 || !allowed(p.id)) {
        t.cancel();
        if (p.addr == null && n > 40) log('direct: no path to peer (NAT)');
        return;
      }
      for (final c in p.candidates) {
        unawaited(_send(p, _tProbe, const [], to: c));
      }
    });
  }

  /// Sends a chat message directly; completes with true once the peer acked.
  Future<bool> sendChat(String peerId, String msgId, String text, {int? ts}) async {
    final p = _peers[peerId];
    if (p == null || !p.up || !allowed(peerId)) return false;
    final done = Completer<bool>();
    _pendingAcks[msgId] = done;
    await _send(p, _tData, utf8.encode(jsonEncode({'id': msgId, 'body': text, 'ts': ?ts})));
    return done.future.timeout(const Duration(seconds: 2), onTimeout: () => false)
        .whenComplete(() => _pendingAcks.remove(msgId));
  }

  void drop(String peerId) {
    final p = _peers.remove(peerId);
    p?.probing?.cancel();
    changed();
  }

  void close() {
    _closed = true;
    for (final p in _peers.values) { p.probing?.cancel(); }
    _peers.clear();
    for (final c in _pendingAcks.values) { if (!c.isCompleted) c.complete(false); }
    _pendingAcks.clear();
    _keepalive?.cancel();
    _sock?.close();
    _sock = null;
  }

  _Peer _peer(String id) => _peers.putIfAbsent(id, () => _Peer(id, myId.compareTo(id) < 0));

  Future<void> _ensureSocket() async {
    if (_sock != null || _closed) return;
    final s = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
    _sock = s;
    s.listen((ev) {
      if (ev != RawSocketEvent.read) return;
      final d = s.receive();
      if (d != null) unawaited(_onPacket(d));
    });
    final port = s.port;
    final cands = <String>[];
    for (final i in await NetworkInterface.list(type: InternetAddressType.IPv4)) {
      for (final a in i.addresses) {
        if ((!a.isLoopback || includeLoopback) && !a.isLinkLocal) cands.add('${a.address}:$port');
      }
    }
    if (includeLoopback) cands.insert(0, '127.0.0.1:$port');
    final pub = useStun ? await _stun() : null;
    if (pub != null) cands.insert(0, pub);
    _myCandidates = cands.take(6).toList();
    log('direct: candidates ${_myCandidates.length}${pub == null ? ' (no STUN)' : ''}');
    _keepalive = Timer.periodic(const Duration(seconds: 5), (_) {
      for (final p in _peers.values) {
        if (p.addr != null && allowed(p.id)) unawaited(_send(p, _tKeepalive, const []));
      }
      changed();
    });
  }

  Completer<String?>? _stunResult;
  Uint8List? _stunTxn;

  Future<String?> _stun() async {
    final s = _sock!;
    for (final (host, port) in stunServers) {
      try {
        final addrs = await InternetAddress.lookup(host, type: InternetAddressType.IPv4)
            .timeout(const Duration(seconds: 2));
        if (addrs.isEmpty) continue;
        _stunTxn = _rand(12);
        _stunResult = Completer<String?>();
        final req = BytesBuilder()
          ..add([0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42])
          ..add(_stunTxn!);
        for (var i = 0; i < 3 && !_stunResult!.isCompleted; i++) {
          s.send(req.toBytes(), addrs.first, port);
          final r = await _stunResult!.future.timeout(const Duration(milliseconds: 700), onTimeout: () => null);
          if (r != null) return r;
        }
      } catch (_) {}
    }
    return null;
  }

  void _onStun(Uint8List d) {
    if (d.length < 20 || _stunTxn == null || _stunResult == null || _stunResult!.isCompleted) return;
    for (var i = 0; i < 12; i++) {
      if (d[8 + i] != _stunTxn![i]) return;
    }
    var o = 20;
    while (o + 4 <= d.length) {
      final type = (d[o] << 8) | d[o + 1], len = (d[o + 2] << 8) | d[o + 3];
      if (o + 4 + len > d.length) break;
      if (type == 0x0020 && len >= 8 && d[o + 5] == 0x01) {
        final port = ((d[o + 6] << 8) | d[o + 7]) ^ 0x2112;
        final ip = [d[o + 8] ^ 0x21, d[o + 9] ^ 0x12, d[o + 10] ^ 0xA4, d[o + 11] ^ 0x42].join('.');
        _stunResult!.complete('$ip:$port');
        return;
      }
      o += 4 + ((len + 3) & ~3);
    }
  }

  Future<void> _send(_Peer p, int type, List<int> body, {(InternetAddress, int)? to}) async {
    final s = _sock, key = p.key, dest = to ?? p.addr;
    if (s == null || key == null || dest == null) return;
    final ctr = p.txCounter++;
    final head = Uint8List(10)..[0] = _magic..[1] = type;
    ByteData.sublistView(head).setUint64(2, ctr);
    final nonce = Uint8List(12)..[0] = p.lowSide ? 1 : 2;
    ByteData.sublistView(nonce).setUint64(4, ctr);
    final box = await _aead.encrypt(body, secretKey: key, nonce: nonce, aad: head);
    s.send([...head, ...box.cipherText, ...box.mac.bytes], dest.$1, dest.$2);
  }

  Future<void> _onPacket(Datagram dg) async {
    final d = dg.data;
    if (d.length >= 20 && d[0] == 0x01 && d[1] == 0x01) return _onStun(d);
    if (d.length < 26 || d[0] != _magic) return;
    final head = d.sublist(0, 10);
    final ctr = ByteData.sublistView(head).getUint64(2);
    for (final p in _peers.values) {
      final key = p.key;
      if (key == null) continue;
      final nonce = Uint8List(12)..[0] = p.lowSide ? 2 : 1; // their direction
      ByteData.sublistView(nonce).setUint64(4, ctr);
      List<int> body;
      try {
        body = await _aead.decrypt(SecretBox(d.sublist(10, d.length - 16), nonce: nonce, mac: Mac(d.sublist(d.length - 16))),
            secretKey: key, aad: head);
      } catch (_) {
        continue; // not this peer
      }
      if (!_fresh(p, ctr) || !allowed(p.id)) return;
      p.lastRx = DateTime.now();
      final from = (dg.address, dg.port);
      switch (head[1]) {
        case _tProbe:
          await _send(p, _tProbeAck, const [], to: from);
          _confirm(p, from);
        case _tProbeAck:
          _confirm(p, from);
        case _tData:
          final m = jsonDecode(utf8.decode(body)) as Map;
          await _send(p, _tAck, utf8.encode(m['id'] as String), to: from);
          onChat(p.id, m);
        case _tAck:
          _pendingAcks.remove(utf8.decode(body))?.complete(true);
        case _tKeepalive:
          break;
      }
      return;
    }
  }

  void _confirm(_Peer p, (InternetAddress, int) from) {
    final was = p.addr;
    p.addr = from;
    p.probing?.cancel();
    if (was == null) {
      log('direct path up');
      changed();
    }
  }

  /// 32-packet sliding replay window.
  bool _fresh(_Peer p, int ctr) {
    if (ctr > p.rxHighest) {
      final shift = ctr - p.rxHighest;
      p.rxWindow = shift >= 32 ? 1 : ((p.rxWindow << shift) | 1) & 0xFFFFFFFF;
      p.rxHighest = ctr;
      return true;
    }
    final back = p.rxHighest - ctr;
    if (back >= 32 || (p.rxWindow >> back) & 1 == 1) return false;
    p.rxWindow |= 1 << back;
    return true;
  }

  static (InternetAddress, int)? _parse(String c) {
    final i = c.lastIndexOf(':');
    if (i <= 0) return null;
    final ip = InternetAddress.tryParse(c.substring(0, i));
    final port = int.tryParse(c.substring(i + 1));
    if (ip == null || ip.type != InternetAddressType.IPv4 || port == null || port <= 0 || port > 65535) return null;
    return (ip, port);
  }

  static Uint8List _rand(int n) {
    final r = Random.secure();
    return Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
  }
}
