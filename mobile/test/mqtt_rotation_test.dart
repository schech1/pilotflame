// NETWORK regression test against PUBLIC brokers (not run by default):
//   flutter test --tags network --run-skipped test/mqtt_rotation_test.dart
// Channel rotation (every 5 min) unsubscribes the oldest topic. With the
// package default (MQTT 3.1) that UNSUBSCRIBE was malformed and brokers cut
// the connection, dropping every relay member every five minutes.
@Tags(['network'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/links.dart';

Uint8List r(int n) => Uint8List.fromList(List.generate(n, (i) => (i * 31 + DateTime.now().microsecond) & 255));

void main() {
  // last one: MQTT over WebSocket, the way a Cloudflare-Tunnel relay is reached
  for (final ep in [...defaultMqttEndpoints.split(','), 'wss://broker.emqx.io:8084/mqtt']) {
    test('MQTT link survives channel rotation $ep', () async {
      var epoch = Rendezvous.epochNow();
      final rv = await Rendezvous.derive(r(16), r(32), r(32));
      final link = MqttLink(rv, ep, epochNow: () => epoch);
      var closed = false;
      link.frames.listen((_) {}, onDone: () => closed = true);
      await link.open();
      await link.send(Uint8List.fromList([1, 2, 3]));
      for (var i = 0; i < 3; i++) {
        epoch++;
        await link.send(Uint8List.fromList([1, 2, 3]));
        await Future<void>.delayed(const Duration(seconds: 2));
        expect(closed, isFalse, reason: 'broker closed the link after rotation $i');
      }
      await link.close();
    }, timeout: const Timeout(Duration(seconds: 90)));
  }
}
