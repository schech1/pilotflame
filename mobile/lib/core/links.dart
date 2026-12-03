// Frame transports for the hub link. The hub protocol (Noise) is end-to-end:
// every link below only carries opaque ciphertext frames.
//   WsLink    – ws://<hub>:8080/v1/ws on the local network
//   MqttLink  – public/self-hosted MQTT broker, bare rotating rendezvous topics
//   NostrLink – public/self-hosted Nostr relay, ephemeral kind 25050 events
import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:bip340/bip340.dart' as bip340;
import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:mqtt_client/mqtt_client.dart';
import 'package:mqtt_client/mqtt_server_client.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

const rvEpochS = 300;
const nostrKind = 25050;
const relayPacketSize = 4352;
const relayMaxFrame = 4096;
const _relayPlainSize = relayPacketSize - 12 - 16;

String _hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
Uint8List _rand(int n) => Uint8List.fromList(List.generate(n, (_) => Random.secure().nextInt(256)));

/// see firmware gh_rendezvous.h
class Rendezvous {
  final Uint8List key;
  Rendezvous(this.key);

  static Future<Rendezvous> derive(List<int> inst, List<int> x, List<int> ed) async =>
      Rendezvous(Uint8List.fromList((await Sha256().hash([...utf8.encode('GH-RV-1'), ...inst, ...x, ...ed])).bytes));

  Future<String> _t(String label, List<int> d) async =>
      _hex((await Hmac.sha256().calculateMac([...utf8.encode(label), ...d], secretKey: SecretKey(key))).bytes)
          .substring(0, 32);

  Future<String> device(int epoch) {
    final be = ByteData(8)..setUint64(0, epoch, Endian.big);
    return _t('dev', be.buffer.asUint8List());
  }

  Future<String> client(List<int> sid, int epoch) {
    final be = ByteData(8)..setUint64(0, epoch, Endian.big);
    return _t('cli', [...sid, ...be.buffer.asUint8List()]);
  }
  static int epochNow() => DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000 ~/ rvEpochS;

  Future<SecretKey> _packetKey(String topic, bool toDevice) async {
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(topic)) throw ArgumentError('invalid relay topic');
    final label = toDevice ? 'GH-RELAY-2/c2d' : 'GH-RELAY-2/d2c';
    return SecretKey((await Hmac.sha256().calculateMac(utf8.encode('$label$topic'), secretKey: SecretKey(key))).bytes);
  }

  /// Relay v2: nonce || AEAD(version, SID, length, frame, zero padding).
  /// Noise authenticates peers independently of this invite-key envelope.
  Future<Uint8List> seal(String topic, bool toDevice, List<int> sid, List<int> frame) async {
    if (sid.length != 8 || frame.length > (toDevice ? 2048 : relayMaxFrame)) {
      throw ArgumentError('invalid relay frame');
    }
    final plain = Uint8List(_relayPlainSize);
    plain[0] = 2;
    plain.setRange(1, 9, sid);
    ByteData.sublistView(plain).setUint16(9, frame.length, Endian.big);
    plain.setRange(11, 11 + frame.length, frame);
    try {
      final box = await Chacha20.poly1305Aead().encrypt(plain,
          secretKey: await _packetKey(topic, toDevice), nonce: _rand(12), aad: utf8.encode(topic));
      return Uint8List.fromList([...box.nonce, ...box.cipherText, ...box.mac.bytes]);
    } finally {
      plain.fillRange(0, plain.length, 0);
    }
  }

  Future<({Uint8List sid, Uint8List frame})> unseal(String topic, bool toDevice, List<int> packet) async {
    if (packet.length != relayPacketSize) throw const FormatException('invalid relay packet size');
    final plain = await Chacha20.poly1305Aead().decrypt(
        SecretBox(packet.sublist(12, packet.length - 16), nonce: packet.sublist(0, 12),
            mac: Mac(packet.sublist(packet.length - 16))),
        secretKey: await _packetKey(topic, toDevice), aad: utf8.encode(topic));
    try {
      final len = (plain[9] << 8) | plain[10];
      if (plain[0] != 2 || len > (toDevice ? 2048 : relayMaxFrame)) {
        throw const FormatException('invalid relay frame');
      }
      return (sid: Uint8List.fromList(plain.sublist(1, 9)), frame: Uint8List.fromList(plain.sublist(11, 11 + len)));
    } finally {
      plain.fillRange(0, plain.length, 0);
    }
  }
}

abstract class FrameLink {
  Stream<Uint8List> get frames;
  Future<void> open();
  Future<void> send(Uint8List frame);
  Future<void> close();
}

class WsLink implements FrameLink {
  final String url;
  WebSocketChannel? _ws;
  bool _closed = false;
  final _ctl = StreamController<Uint8List>();
  WsLink(this.url);
  @override
  Stream<Uint8List> get frames => _ctl.stream;
  @override
  Future<void> open() async {
    _ws = WebSocketChannel.connect(Uri.parse(url));
    _ws!.stream.listen((d) {
      if (!_closed && !_ctl.isClosed && d is List<int>) _ctl.add(Uint8List.fromList(d));
    }, onDone: _finish, onError: (_) => _finish());
    await _ws!.ready.timeout(const Duration(seconds: 8));
    if (_closed) await _ws!.sink.close();
  }

  void _finish() {
    if (!_ctl.isClosed) unawaited(_ctl.close());
  }

  @override
  Future<void> send(Uint8List f) async {
    if (_closed) throw StateError('link closed');
    _ws?.sink.add(f);
  }
  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _finish();
    await _ws?.sink.close();
  }
}

/// Fixed-size authenticated envelopes, with rotating channels in both directions.
abstract class RelayLink implements FrameLink {
  final Rendezvous rv;
  final Uint8List sid = _rand(8);
  List<String> myTopics = const [];
  final int Function() _epochNow;
  int _epoch = -1;
  Timer? _timer;
  bool _closed = false;
  bool _backendReady = false;
  Future<void>? _closeFuture;
  Future<void> _rx = Future.value(), _rotation = Future.value();
  final _ctl = StreamController<Uint8List>();
  RelayLink(this.rv, {int Function()? epochNow}) : _epochNow = epochNow ?? Rendezvous.epochNow;

  @override
  Stream<Uint8List> get frames => _ctl.stream;
  Future<void> publish(String topic, Uint8List payload);
  Future<void> connectBackend();
  Future<void> setTopics(List<String> topics);

  Future<List<String>> _topics(int epoch) => Future.wait([
    for (final e in [epoch - 1, epoch, epoch + 1]) rv.client(sid, e),
  ]);

  Future<void> _rotateTopics() {
    final next = _rotation.then((_) async {
      if (_closed) return;
      final epoch = _epochNow();
      if (epoch == _epoch) return;
      final topics = await _topics(epoch);
      if (_closed) return;
      await setTopics(topics);
      myTopics = topics;
      _epoch = epoch;
    });
    _rotation = next.catchError((Object _) {});
    return next;
  }

  @override
  Future<void> open() async {
    if (_closed) return;
    _epoch = _epochNow();
    myTopics = await _topics(_epoch);
    if (_closed) return;
    await connectBackend();
    if (_closed) { await closeBackend(); return; }
    _backendReady = true;
    _timer = Timer.periodic(const Duration(seconds: 5), (_) {
      unawaited(_rotateTopics().catchError((Object _) => dead()));
    });
  }

  void inbound(String topic, List<int> p) {
    if (!myTopics.contains(topic) || p.length != relayPacketSize || _closed) return;
    final packet = Uint8List.fromList(p);
    // AEAD is asynchronous. Preserve wire order for the inner Noise nonces.
    _rx = _rx.then((_) async {
      if (_closed) return;
      final decoded = await rv.unseal(topic, false, packet);
      if (_closed || !_sameSid(decoded.sid)) return;
      if (decoded.frame.isEmpty) {
        dead();
      } else {
        _ctl.add(decoded.frame);
      }
    }).catchError((Object _) {}); // malformed/foreign packets never reach Noise
  }

  bool _sameSid(List<int> other) {
    var diff = 0;
    for (var i = 0; i < sid.length; i++) { diff |= sid[i] ^ other[i]; }
    return diff == 0;
  }

  @override
  Future<void> send(Uint8List f) async {
    if (_closed) throw StateError('relay closed');
    await _rotateTopics();
    final topic = await rv.device(_epochNow());
    await publish(topic, await rv.seal(topic, true, sid, f));
  }

  Future<void> closeBackend();
  @override
  Future<void> close() => _closeFuture ??= _close();

  Future<void> _close() async {
    final sendClose = !_closed && _backendReady;
    _closed = true;
    _timer?.cancel();
    if (!_ctl.isClosed) unawaited(_ctl.close());
    if (sendClose) {
      try {
        final topic = await rv.device(_epochNow());
        await publish(topic, await rv.seal(topic, true, sid, Uint8List(0)))
            .timeout(const Duration(seconds: 1));
      } catch (_) {}
    }
    await closeBackend();
  }

  void dead() {
    _closed = true;
    _timer?.cancel();
    if (!_ctl.isClosed) _ctl.close();
  }
}

class MqttLink extends RelayLink {
  final String endpoint; // mqtts://host:port, or wss://host/path (MQTT over WebSocket)
  MqttServerClient? _c;
  final _subscriptions = <String>{};
  final _pending = <String, Completer<void>>{};
  MqttLink(super.rv, this.endpoint, {super.epochNow});

  @override
  Future<void> connectBackend() async {
    final u = Uri.parse(endpoint);
    if (u.scheme != 'mqtts' && u.scheme != 'wss') throw ArgumentError('only mqtts:// or wss:// (TLS) allowed');
    final MqttServerClient c;
    if (u.scheme == 'wss') {
      // TLS comes from the wss:// URL; credentials go in the MQTT CONNECT, not the URL
      c = MqttServerClient.withPort(Uri(scheme: 'wss', host: u.host, path: u.path).toString(), _hex(_rand(8)), u.hasPort ? u.port : 443)
        ..useWebSocket = true
        ..websocketProtocols = MqttClientConstants.protocolsSingleDefault;
    } else {
      c = MqttServerClient.withPort(u.host, _hex(_rand(8)), u.hasPort ? u.port : 8883)..secure = true;
    }
    // The package defaults to MQTT 3.1 and then sends UNSUBSCRIBE without the
    // mandatory QoS-1 header bits; emqx drops the connection at every channel
    // rotation (every 5 min). MQTT 3.1.1 writes the header correctly.
    c.setProtocolV311();
    c.keepAlivePeriod = 30;
    c.logging(on: false);
    final cred = u.userInfo.split(':');
    c.connectionMessage = MqttConnectMessage().startClean();
    if (u.userInfo.isNotEmpty && cred.length == 2) {
      c.connectionMessage = c.connectionMessage!.authenticateAs(Uri.decodeComponent(cred[0]), Uri.decodeComponent(cred[1]));
    }
    c.onDisconnected = dead;
    c.onSubscribed = (topic) => _pending.remove(topic)?.complete();
    c.onSubscribeFail = (topic) => _pending.remove(topic)?.completeError(StateError('subscription rejected'));
    _c = c;
    await c.connect().timeout(const Duration(seconds: 10));
    if (_closed) { c.disconnect(); return; }
    if (c.connectionStatus?.state != MqttConnectionState.connected) throw StateError('Broker unreachable');
    c.updates!.listen((msgs) {
      for (final m in msgs) {
        final p = m.payload as MqttPublishMessage;
        inbound(m.topic, p.payload.message);
      }
    });
    await setTopics(myTopics);
  }

  @override
  Future<void> setTopics(List<String> topics) async {
    for (final topic in topics.where((t) => !_subscriptions.contains(t))) {
      final ready = Completer<void>();
      _pending[topic] = ready;
      if (_c!.subscribe(topic, MqttQos.atMostOnce) == null) {
        _pending.remove(topic);
        throw StateError('subscription failed');
      }
      try {
        await ready.future.timeout(const Duration(seconds: 5));
        _subscriptions.add(topic);
      } finally {
        _pending.remove(topic);
      }
    }
    for (final old in _subscriptions.difference(topics.toSet())) {
      _c!.unsubscribe(old);
    }
    _subscriptions..clear()..addAll(topics);
  }

  @override
  Future<void> publish(String topic, Uint8List payload) async {
    final b = MqttClientPayloadBuilder()..addBuffer(MqttByteBuffer.fromList(payload).buffer!);
    final c = _c;
    if (c == null || c.connectionStatus?.state != MqttConnectionState.connected) throw StateError('relay disconnected');
    c.publishMessage(topic, MqttQos.atMostOnce, b.payload!, retain: false);
  }

  @override
  Future<void> closeBackend() async => _c?.disconnect();
}

class NostrLink extends RelayLink {
  final String relay; // wss://...
  WebSocketChannel? _ws;
  final String _sk = _hex(_rand(32)); // fresh identity; one connection remains linkable
  late final String _pk = bip340.getPublicKey(_sk);
  final _seen = <String>{};
  NostrLink(super.rv, this.relay);

  @override
  Future<void> connectBackend() async {
    if (!relay.startsWith('wss://')) throw ArgumentError('nur wss:// (TLS) erlaubt');
    _ws = WebSocketChannel.connect(Uri.parse(relay));
    _ws!.stream.listen((d) {
      try {
        final m = jsonDecode(d as String) as List;
        if (m[0] == 'EVENT' && m.length > 2) {
          final ev = m[2] as Map;
          final id = ev['id'] as String;
          if (ev['kind'] != nostrKind || !_seen.add(id)) return;
          if (_seen.length > 256) _seen.remove(_seen.first);
          final t = ((ev['tags'] as List).first as List)[1] as String;
          inbound(t, base64.decode(ev['content'] as String));
        }
      } catch (_) {}
    }, onDone: dead, onError: (_) => dead());
    await _ws!.ready.timeout(const Duration(seconds: 10));
    if (_closed) { await _ws!.sink.close(); return; }
    await setTopics(myTopics);
  }

  @override
  Future<void> setTopics(List<String> topics) async {
    final since = DateTime.now().millisecondsSinceEpoch ~/ 1000 - 30;
    _ws!.sink.add(jsonEncode(['REQ', 'c', {'kinds': [nostrKind], '#t': topics, 'since': since}]));
  }

  @override
  Future<void> publish(String topic, Uint8List payload) async {
    final ts = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final content = base64.encode(payload);
    final ser = '[0,"$_pk",$ts,$nostrKind,[["t","$topic"]],"$content"]';
    final id = _hex((await Sha256().hash(utf8.encode(ser))).bytes);
    final sig = bip340.sign(_sk, id, _hex(_rand(32)));
    _ws?.sink.add(jsonEncode(['EVENT', {
      'id': id, 'pubkey': _pk, 'created_at': ts, 'kind': nostrKind,
      'tags': [['t', topic]], 'content': content, 'sig': sig,
    }]));
  }

  @override
  Future<void> closeBackend() async => _ws?.sink.close();
}

/// Address formats: `ws(s)://...`, `mqtt:ep1,ep2`, `nostr:ep1,ep2`.
List<String> endpointsOf(String addr) {
  final i = addr.indexOf(':');
  final kind = addr.substring(0, i);
  if (kind != 'mqtt' && kind != 'nostr') return [addr];
  return addr.substring(i + 1).split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList();
}

String linkKind(String addr) =>
    addr.startsWith('mqtt:') ? 'mqtt' : addr.startsWith('nostr:') ? 'nostr' : 'local';

/// Only these address forms exist: the hub's local WebSocket and MQTT/Nostr relays.
bool isSupportedAddress(String addr) =>
    addr.startsWith('ws://') || addr.startsWith('mqtt:') || addr.startsWith('nostr:');

Future<FrameLink> makeLink(String addr, String endpoint, List<int> inst, List<int> x, List<int> ed) async {
  switch (linkKind(addr)) {
    case 'mqtt':
      return MqttLink(await Rendezvous.derive(inst, x, ed), endpoint);
    case 'nostr':
      return NostrLink(await Rendezvous.derive(inst, x, ed), endpoint);
    default:
      return WsLink(endpoint);
  }
}

const defaultMqttEndpoints = 'mqtts://broker.emqx.io:8883,mqtts://broker.hivemq.com:8883,mqtts://test.mosquitto.org:8886';
const defaultNostrEndpoints = 'wss://nos.lol,wss://relay.primal.net,wss://nostr.mom';
