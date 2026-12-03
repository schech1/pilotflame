// Cross-language tests call the actual firmware C codec, not a second Dart port.
// First build the host core: dev/tests/host/build.sh
import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/links.dart';

typedef _SealNative = Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Bool,
    Pointer<Uint8>, Pointer<Uint8>, UintPtr, Pointer<Uint8>);
typedef _Seal = int Function(Pointer<Uint8>, Pointer<Uint8>, bool,
    Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _OpenNative = Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Bool,
    Pointer<Uint8>, UintPtr, Pointer<Uint8>, Pointer<Uint8>, UintPtr, Pointer<UintPtr>);
typedef _Open = int Function(Pointer<Uint8>, Pointer<Uint8>, bool,
    Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>, int, Pointer<UintPtr>);

class FirmwareCodec {
  final lib = DynamicLibrary.open('../build/host/libghcore.${Platform.isMacOS ? 'dylib' : 'so'}');
  late final _seal = lib.lookupFunction<_SealNative, _Seal>('gh_rv_seal');
  late final _open = lib.lookupFunction<_OpenNative, _Open>('gh_rv_open');
  final _malloc = DynamicLibrary.process().lookupFunction<Pointer<Uint8> Function(UintPtr), Pointer<Uint8> Function(int)>('malloc');
  final _free = DynamicLibrary.process().lookupFunction<Void Function(Pointer<Uint8>), void Function(Pointer<Uint8>)>('free');
  final _buffers = <Pointer<Uint8>>[];

  FirmwareCodec() {
    lib.lookupFunction<Int32 Function(), int Function()>('gh_noise_global_init')();
  }

  Pointer<Uint8> _buf(List<int> data) {
    final p = _malloc(data.isEmpty ? 1 : data.length);
    if (p == nullptr) throw StateError('malloc failed');
    _buffers.add(p);
    p.asTypedList(data.length).setAll(0, data);
    return p;
  }

  T _using<T>(T Function() run) {
    try { return run(); } finally {
      for (final p in _buffers) { _free(p); }
      _buffers.clear();
    }
  }

  Uint8List seal(Rendezvous rv, String topic, bool toDevice, List<int> sid, List<int> frame) => _using(() {
    final out = _buf(List.filled(relayPacketSize, 0));
    final r = _seal(_buf(rv.key), _buf([...utf8.encode(topic), 0]), toDevice,
        _buf(sid), _buf(frame), frame.length, out);
    expect(r, 0);
    return Uint8List.fromList(out.asTypedList(relayPacketSize));
  });

  ({int result, List<int> sid, List<int> frame}) open(Rendezvous rv, String topic, bool toDevice, List<int> packet,
      {int capacity = relayMaxFrame}) => _using(() {
    final sid = _buf(List.filled(8, 255)), frame = _buf(List.filled(capacity, 255));
    final len = _buf(List.filled(sizeOf<UintPtr>(), 0)).cast<UintPtr>();
    final r = _open(_buf(rv.key), _buf([...utf8.encode(topic), 0]), toDevice,
        _buf(packet), packet.length, sid, frame, capacity, len);
    if (r != 0) {
      expect(len.value, 0);
      expect(sid.asTypedList(8), List.filled(8, 0));
      expect(frame.asTypedList(capacity), List.filled(capacity, 0));
    }
    return (result: r, sid: List.of(sid.asTypedList(8)), frame: List.of(frame.asTypedList(len.value)));
  });
}

class MemoryRelay extends RelayLink {
  final subscriptions = <List<String>>[];
  final sent = <({String topic, Uint8List payload})>[];
  MemoryRelay(super.rv, {required super.epochNow});
  @override
  Future<void> connectBackend() => setTopics(myTopics);
  @override
  Future<void> setTopics(List<String> topics) async => subscriptions.add(List.of(topics));
  @override
  Future<void> publish(String topic, Uint8List payload) async => sent.add((topic: topic, payload: payload));
  @override
  Future<void> closeBackend() async {}
}

void main() {
  final c = FirmwareCodec();
  final rv = Rendezvous(Uint8List.fromList(List.generate(32, (i) => i)));
  final sid = Uint8List.fromList([0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4]);

  for (final toDevice in [true, false]) {
    for (final size in [0, 1, 98, 1024, toDevice ? 2048 : 4096]) {
      test('C <-> Dart envelope direction=$toDevice frame=$size', () async {
        final topic = toDevice ? await rv.device(12345) : await rv.client(sid, 12345);
        final frame = List.generate(size, (i) => i & 255);
        final cp = c.seal(rv, topic, toDevice, sid, frame);
        final decoded = await rv.unseal(topic, toDevice, cp);
        expect(decoded.sid, sid);
        expect(decoded.frame, frame);
        final dp = await rv.seal(topic, toDevice, sid, frame);
        expect(cp.length, relayPacketSize);
        expect(dp.length, relayPacketSize);
        final opened = c.open(rv, topic, toDevice, dp);
        expect(opened.result, 0);
        expect(opened.sid, sid);
        expect(opened.frame, frame);
        expect(dp, isNot(cp)); // fresh nonce even for identical frames
        // SID and length are inside authenticated ciphertext, with no v1 header.
        expect(base64.encode(dp).contains(base64.encode(sid)), isFalse);
      });
    }
  }

  test('tampering, wrong key/topic/direction, truncation and legacy packets fail closed', () async {
    final topic = await rv.device(12345), otherTopic = await rv.device(12346);
    final packet = await rv.seal(topic, true, sid, [1, 1, 2, 3]);
    for (final offset in [0, 12, 21, 1000, relayPacketSize - 1]) {
      final bad = Uint8List.fromList(packet)..[offset] ^= 1;
      await expectLater(rv.unseal(topic, true, bad), throwsA(isA<SecretBoxAuthenticationError>()));
      expect(c.open(rv, topic, true, bad).result, -1);
    }
    final otherRv = Rendezvous(Uint8List(32));
    for (final (key, channel, direction, payload) in [
      (rv, otherTopic, true, packet), (rv, topic, false, packet), (otherRv, topic, true, packet),
      (rv, topic, true, packet.sublist(1)), (rv, topic, true, [...packet, 0]),
      (rv, topic, true, [1, ...sid, 1, 1, 2, 3]),
    ]) {
      await expectLater(key.unseal(channel, direction, payload), throwsA(anything));
      expect(c.open(key, channel, direction, payload).result, -1);
    }
    expect(c.open(rv, topic, true, packet, capacity: 3).result, -1);
    await expectLater(rv.seal(topic, true, sid, Uint8List(2049)), throwsArgumentError);
    await expectLater(rv.seal(topic, false, sid, Uint8List(4097)), throwsArgumentError);
  });

  test('authenticated invalid version and lengths are rejected', () async {
    final topic = await rv.device(12345);
    final key = SecretKey((await Hmac.sha256().calculateMac(utf8.encode('GH-RELAY-2/c2d$topic'), secretKey: SecretKey(rv.key))).bytes);
    for (final (version, len) in [(1, 0), (2, 2049), (2, 65535)]) {
      final plain = Uint8List(relayPacketSize - 28)..[0] = version;
      plain.setRange(1, 9, sid);
      ByteData.sublistView(plain).setUint16(9, len);
      final box = await Chacha20.poly1305Aead().encrypt(plain, secretKey: key, aad: utf8.encode(topic));
      final packet = [...box.nonce, ...box.cipherText, ...box.mac.bytes];
      await expectLater(rv.unseal(topic, true, packet), throwsFormatException);
      expect(c.open(rv, topic, true, packet).result, -1);
    }
  });

  test('failed/open-only relay closes without waiting for a frame listener', () async {
    final link = MemoryRelay(rv, epochNow: () => 12345);
    await link.open();
    await link.close().timeout(const Duration(seconds: 2));
  });

  test('bidirectional topics rotate, preserving SID and ordered Noise frames', () async {
    var epoch = 12345;
    final link = MemoryRelay(rv, epochNow: () => epoch);
    final received = StreamIterator(link.frames);
    await link.open();
    final oldTopics = List.of(link.myTopics);
    expect(oldTopics.length, 3);
    await link.send(Uint8List.fromList([1, 1, 2, 3]));
    final oldDevice = link.sent.last.topic;
    epoch++;
    await link.send(Uint8List.fromList([3, 4]));
    expect(link.sent.last.topic, isNot(oldDevice));
    expect(link.myTopics, [oldTopics[1], oldTopics[2], await rv.client(link.sid, epoch + 1)]);
    final decoded = c.open(rv, link.sent.last.topic, true, link.sent.last.payload);
    expect(decoded.sid, link.sid);
    expect(decoded.frame, [3, 4]);
    final t = await rv.client(link.sid, epoch);
    // Foreign SID and malformed envelopes must not reach the hub link.
    link.inbound(t, await rv.seal(t, false, sid, [9]));
    link.inbound(t, [1, 9]);
    final first = c.seal(rv, t, false, link.sid, [2, 1]);
    final second = c.seal(rv, t, false, link.sid, [3, 2]);
    link.inbound(t, first);
    link.inbound(t, second);
    expect(await received.moveNext().timeout(const Duration(seconds: 5)), isTrue);
    expect(received.current, [2, 1]);
    expect(await received.moveNext().timeout(const Duration(seconds: 5)), isTrue);
    expect(received.current, [3, 2]);
    // Jump beyond the overlap window: no permanent reply topic remains.
    epoch += 3;
    await link.send(Uint8List.fromList([3, 5]));
    expect(link.myTopics.toSet().intersection(oldTopics.toSet()), isEmpty);
    final closing = link.close();
    expect(await received.moveNext().timeout(const Duration(seconds: 5)), isFalse);
    await closing;
    final close = link.sent.last;
    expect(close.payload.length, relayPacketSize);
    expect(c.open(rv, close.topic, true, close.payload).frame, isEmpty);
    await received.cancel();
  });
}
