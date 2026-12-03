import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/mailbox.dart';
import 'package:pilotflame/crypto/noise.dart';

void main() {
  final inst = List<int>.generate(16, (i) => i);

  test('recipient opens a message sealed to its prekey and identity', () async {
    final alice = await KeyPair25519.generate(), bob = await KeyPair25519.generate();
    final prekey = await KeyPair25519.generate();
    final blob = await sealMail(inst: inst, me: alice, ikR: bob.pk, pkR: prekey.pk, plaintext: utf8.encode('hi bob'));
    expect(mailPrekey(blob), prekey.pk);
    final pt = await openMail(inst: inst, me: bob, ikS: alice.pk, prekeySk: prekey.sk, blob: blob);
    expect(utf8.decode(pt), 'hi bob');
  });

  test('a forged sender is rejected', () async {
    final alice = await KeyPair25519.generate(), bob = await KeyPair25519.generate();
    final mallory = await KeyPair25519.generate(), prekey = await KeyPair25519.generate();
    final blob = await sealMail(inst: inst, me: mallory, ikR: bob.pk, pkR: prekey.pk, plaintext: [1]);
    expect(() => openMail(inst: inst, me: bob, ikS: alice.pk, prekeySk: prekey.sk, blob: blob),
        throwsA(isA<MailboxException>()));
  });

  test('a hub that swaps in its own prekey still cannot read the message', () async {
    final alice = await KeyPair25519.generate(), bob = await KeyPair25519.generate();
    final hubPrekey = await KeyPair25519.generate(), hubIdentity = await KeyPair25519.generate();
    final blob = await sealMail(inst: inst, me: alice, ikR: bob.pk, pkR: hubPrekey.pk, plaintext: [1, 2, 3]);
    // the hub knows the prekey secret but not Bob's identity key
    expect(() => openMail(inst: inst, me: hubIdentity, ikS: alice.pk, prekeySk: hubPrekey.sk, blob: blob),
        throwsA(isA<MailboxException>()));
  });

  test('another instance cannot open it (bound to this hub)', () async {
    final alice = await KeyPair25519.generate(), bob = await KeyPair25519.generate();
    final prekey = await KeyPair25519.generate();
    final blob = await sealMail(inst: inst, me: alice, ikR: bob.pk, pkR: prekey.pk, plaintext: [1]);
    expect(() => openMail(inst: List.filled(16, 9), me: bob, ikS: alice.pk, prekeySk: prekey.sk, blob: blob),
        throwsA(isA<MailboxException>()));
  });
}
