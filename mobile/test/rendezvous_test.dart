// Rendezvous channel names must match the firmware C code byte for byte.
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/links.dart';

import 'vectors.dart';

void main() {
  for (final (i, v) in loadVectors('rendezvous.json').indexed) {
    test('rendezvous vector $i (firmware C <-> Dart)', () async {
      final rv = await Rendezvous.derive(hex(v['inst']), hex(v['x']), hex(v['ed']));
      expect(rv.key, hex(v['key']));
      expect(await rv.device(v['epoch']), v['device']);
      expect(await rv.client(hex(v['sid']), v['epoch']), v['client']);
    });
  }
  test('endpoint list parsing', () {
    expect(endpointsOf('mqtt:mqtts://a:8883, mqtts://b:8883'), ['mqtts://a:8883', 'mqtts://b:8883']);
    expect(endpointsOf('ws://192.168.1.2:8080/v1/ws'), ['ws://192.168.1.2:8080/v1/ws']);
    expect(linkKind('nostr:wss://x'), 'nostr');
  });
}
