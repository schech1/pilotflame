// Byte-exact interoperability with the FIRMWARE C Noise implementation.
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/crypto/noise.dart';

import 'vectors.dart';

void main() {
  for (final (i, v) in loadVectors('noise_ik.json').indexed) {
    test('noise IK vector $i (firmware C <-> Dart)', () async {
      final iS = await KeyPair25519.fromSeed(hex(v['i_s']));
      final rS = await KeyPair25519.fromSeed(hex(v['r_s']));
      final ini = await HandshakeIK.create(
          initiator: true, prologue: hex(v['prologue']), s: iS, rs: rS.pk,
          fixedEphemeral: await KeyPair25519.fromSeed(hex(v['i_e'])));
      final rsp = await HandshakeIK.create(
          initiator: false, prologue: hex(v['prologue']), s: rS,
          fixedEphemeral: await KeyPair25519.fromSeed(hex(v['r_e'])));
      final m1 = await ini.writeMsg1(hex(v['p1']));
      expect(m1, hex(v['msg1']));
      expect(await rsp.readMsg1(m1), hex(v['p1']));
      expect(rsp.rs, iS.pk);
      final m2 = await rsp.writeMsg2(hex(v['p2']));
      expect(m2, hex(v['msg2']));
      expect(await ini.readMsg2(m2), hex(v['p2']));
      final (tx, rx, hh) = await ini.split();
      expect(hh, hex(v['hh']));
      expect(await tx.encrypt(const [], 'transport'.codeUnits), hex(v['transport_ct']));
      final (rtx, rrx, _) = await rsp.split();
      expect(await rrx.decrypt(const [], hex(v['transport_ct'])), 'transport'.codeUnits);
      expect(await rx.decrypt(const [], await rtx.encrypt(const [], [1, 2, 3])), [1, 2, 3]);
    });
  }

  test('tampered ciphertext rejected', () async {
    final a = await KeyPair25519.generate(), b = await KeyPair25519.generate();
    final ini = await HandshakeIK.create(initiator: true, prologue: const [], s: a, rs: b.pk);
    final rsp = await HandshakeIK.create(initiator: false, prologue: const [], s: b);
    final m1 = await ini.writeMsg1(const []);
    m1[m1.length - 1] ^= 1;
    expect(() => rsp.readMsg1(m1), throwsA(isA<NoiseException>()));
  });
}
