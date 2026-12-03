// NETWORK test against PUBLIC brokers/relays with synthetic data (not run in CI by default).
//   flutter test --tags network test/public_relay_test.dart
@Tags(['network'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:bip340/bip340.dart' as bip340;
import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/links.dart';
import 'package:mqtt_client/mqtt_client.dart';
import 'package:mqtt_client/mqtt_server_client.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

Uint8List r(int n) => Uint8List.fromList(List.generate(n, (i) => (i * 37 + DateTime.now().microsecond) & 255));
String hx(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  final results = <String>[];
  // ignore: avoid_print
  tearDownAll(() => results.forEach(print));

  for (final ep in defaultMqttEndpoints.split(',')) {
    test('MQTT round trip $ep', () async {
      final rv = await Rendezvous.derive(r(16), r(32), r(32));
      final link = MqttLink(rv, ep);
      final sw = Stopwatch()..start();
      try {
        await link.open();
        // fake device: raw client on the device channel
        final u = Uri.parse(ep);
        final dev = MqttServerClient.withPort(u.host, 'gdev${hx(r(6))}', u.port)..secure = true..logging(on: false);
        dev.connectionMessage = MqttConnectMessage().startClean();
        await dev.connect();
        final devTopic = await rv.device(Rendezvous.epochNow());
        dev.subscribe(devTopic, MqttQos.atMostOnce);
        final got = Completer<List<int>>();
        dev.updates!.listen((m) => got.isCompleted ? null : got.complete((m.first.payload as MqttPublishMessage).payload.message));
        await Future.delayed(const Duration(seconds: 1));
        await link.send(Uint8List.fromList([1, 1, 2, 3]));
        final p = await got.future.timeout(const Duration(seconds: 8));
        expect(p.length, relayPacketSize);
        final decoded = await rv.unseal(devTopic, true, p);
        expect(decoded.sid, link.sid);
        expect(decoded.frame, [1, 1, 2, 3]);
        // device answers on the client channel
        final back = link.frames.first.timeout(const Duration(seconds: 8));
        final replyTopic = await rv.client(link.sid, Rendezvous.epochNow());
        final reply = await rv.seal(replyTopic, false, link.sid, [9, 9]);
        final b = MqttClientPayloadBuilder()..addBuffer(MqttByteBuffer.fromList(reply).buffer!);
        dev.publishMessage(replyTopic, MqttQos.atMostOnce, b.payload!);
        expect(await back, [9, 9]);
        results.add('OK  $ep ${sw.elapsedMilliseconds}ms');
        dev.disconnect();
      } catch (e) {
        results.add('ERR $ep $e');
        rethrow;
      } finally {
        await link.close();
      }
    }, timeout: const Timeout(Duration(seconds: 40)));
  }

  for (final ep in [...defaultNostrEndpoints.split(','), 'wss://nostr.mom', 'wss://relay.nostr.band']) {
    test('Nostr round trip $ep', () async {
      final rv = await Rendezvous.derive(r(16), r(32), r(32));
      final link = NostrLink(rv, ep);
      final sw = Stopwatch()..start();
      try {
        await link.open();
        final devTopic = await rv.device(Rendezvous.epochNow());
        final dev = WebSocketChannel.connect(Uri.parse(ep));
        await dev.ready;
        final got = Completer<List<int>>();
        dev.stream.listen((d) {
          final m = jsonDecode(d) as List;
          if (m[0] == 'EVENT' && !got.isCompleted) got.complete(base64.decode(m[2]['content']));
        });
        dev.sink.add(jsonEncode(['REQ', 'd', {'kinds': [nostrKind], '#t': [devTopic], 'since': DateTime.now().millisecondsSinceEpoch ~/ 1000 - 30}]));
        await Future.delayed(const Duration(seconds: 1));
        await link.send(Uint8List.fromList([1, 1, 2, 3]));
        final p = await got.future.timeout(const Duration(seconds: 10));
        expect(p.length, relayPacketSize);
        final decoded = await rv.unseal(devTopic, true, p);
        expect(decoded.sid, link.sid);
        expect(decoded.frame, [1, 1, 2, 3]);
        // device answers
        final back = link.frames.first.timeout(const Duration(seconds: 10));
        final sk = hx(r(32)), pk = bip340.getPublicKey(sk);
        final ts = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        final t = await rv.client(link.sid, Rendezvous.epochNow());
        final ct = base64.encode(await rv.seal(t, false, link.sid, [9, 9]));
        final id = hx((await Sha256().hash(utf8.encode('[0,"$pk",$ts,$nostrKind,[["t","$t"]],"$ct"]'))).bytes);
        dev.sink.add(jsonEncode(['EVENT', {'id': id, 'pubkey': pk, 'created_at': ts, 'kind': nostrKind,
          'tags': [['t', t]], 'content': ct, 'sig': bip340.sign(sk, id, hx(r(32)))}]));
        expect(await back, [9, 9]);
        results.add('OK  $ep ${sw.elapsedMilliseconds}ms');
        await dev.sink.close();
      } catch (e) {
        results.add('ERR $ep $e');
        rethrow;
      } finally {
        await link.close();
      }
    }, timeout: const Timeout(Duration(seconds: 40)));
  }
}
