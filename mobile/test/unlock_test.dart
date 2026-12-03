// Dart owner-unlock client <-> FIRMWARE unlock responder (C via dev/tools/unlock_responder.py). EMULATED.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/crypto/noise.dart';
import 'package:pilotflame/prov/ble_unlock.dart';

import 'vectors.dart';

void main() {
  test('owner unlock interoperates with firmware responder', () async {
    final p = await Process.start('../.venv/bin/python', ['../dev/tools/unlock_responder.py']);
    final lines = StreamIterator(p.stdout.transform(utf8.decoder).transform(const LineSplitter()));
    await lines.moveNext();
    final info = jsonDecode(lines.current);
    Future<Uint8List> x(Uint8List f) async {
      p.stdin.writeln(f.map((b) => b.toRadixString(16).padLeft(2, '0')).join());
      await lines.moveNext();
      return hex(lines.current);
    }

    final secret = Uint8List.fromList(List.generate(32, (i) => i * 7 % 256));
    final s = await UnlockSession.create(
        inst: hex(info['inst']), unlockPk: hex(info['unlock_pk']),
        holder: await KeyPair25519.fromSeed(hex(info['owner_sk'])), secret: secret);
    final r2 = await x(await s.msg1());
    final r4 = await x(await s.msg3(r2));
    expect(await s.finish(r4), isTrue);
    await lines.moveNext();
    expect(lines.current, 'DONE ${secret.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}');
    p.kill();
  });

  test('foreign phone key is rejected by firmware', () async {
    final p = await Process.start('../.venv/bin/python', ['../dev/tools/unlock_responder.py']);
    final lines = StreamIterator(p.stdout.transform(utf8.decoder).transform(const LineSplitter()));
    await lines.moveNext();
    final info = jsonDecode(lines.current);
    final s = await UnlockSession.create(
        inst: hex(info['inst']), unlockPk: hex(info['unlock_pk']),
        holder: await KeyPair25519.generate(), secret: Uint8List(32));
    final m1 = await s.msg1();
    p.stdin.writeln(m1.map((b) => b.toRadixString(16).padLeft(2, '0')).join());
    await lines.moveNext();
    expect(lines.current, '7f');
    expect(() => s.msg3(hex(lines.current)), throwsA(isA<UnlockException>()));
    p.kill();
  });
}
