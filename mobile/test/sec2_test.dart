// ESP protocomm Security 2 against vectors from Espressif's reference client.
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/prov/sec2.dart';

import 'vectors.dart';

BigInt big(String h) => BigInt.parse(h, radix: 16);

void main() {
  for (final (i, v) in loadVectors('sec2_srp6a.json').indexed) {
    test('sec2 SRP6a + AES-GCM vector $i', () async {
      final c = Srp6aClient(v['username'], v['password'], fixedA: big(v['a']));
      expect(c.A, hex(v['A']));
      final m = await c.processChallenge(hex(v['salt']), hex(v['B']));
      expect(m, hex(v['M']));
      expect(c.K, hex(v['K']));
      expect(c.verifyServer(hex(v['HAMK'])), isTrue);
      expect(c.verifyServer(List.filled(64, 0)), isFalse);
      final s = Sec2Session(c.K!, hex(v['nonce']));
      expect(await s.encrypt(hex(v['plain1'])), hex(v['cipher1']));
      expect(await s.decrypt(hex(v['cipher2'])), hex(v['plain2']));
    });
  }

  test('wrong password gives different proof', () async {
    final v = loadVectors('sec2_srp6a.json').first;
    final c = Srp6aClient(v['username'], 'falsch', fixedA: big(v['a']));
    expect(await c.processChallenge(hex(v['salt']), hex(v['B'])), isNot(hex(v['M'])));
  });
}
