// Offline messages ("mailbox").
//
// The recipient keeps a few one-time X25519 prekeys on the hub. The sender
// takes one and encrypts to it AND to the recipient's verified identity key:
//
//   dh1 = DH(e, IK_r)      only the recipient can compute it
//   dh2 = DH(IK_s, IK_r)   authenticates the sender (verified identity)
//   dh3 = DH(e, PK_r)      forward secrecy: PK_r is deleted after reading
//   key = HKDF-SHA256(dh1 || dh2 || dh3, salt = SHA256("GH-MBOX-1" || inst),
//                     info = e || IK_s || IK_r || PK_r)
//
// A hub that swaps in its own prekey still lacks IK_r and cannot read or forge
// messages. Blob: 0x01 | e(32) | PK_r(32) | ChaCha20-Poly1305(key, nonce 0, AD = header).
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' hide CipherState;

import '../crypto/noise.dart';

const _version = 1;
final _aead = Chacha20.poly1305Aead();

class MailboxException implements Exception {
  final String msg;
  MailboxException(this.msg);
  @override
  String toString() => msg;
}

Future<SecretKey> _key(List<int> inst, List<int> dh1, List<int> dh2, List<int> dh3, List<int> e, List<int> ikS,
    List<int> ikR, List<int> pkR) async {
  final salt = (await Sha256().hash([...utf8.encode('GH-MBOX-1'), ...inst])).bytes;
  return Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: SecretKey([...dh1, ...dh2, ...dh3]), nonce: salt, info: [...e, ...ikS, ...ikR, ...pkR]);
}

/// Encrypts [plaintext] for the recipient [ikR] using its one-time prekey [pkR].
Future<Uint8List> sealMail({required List<int> inst, required KeyPair25519 me, required List<int> ikR,
    required List<int> pkR, required List<int> plaintext}) async {
  final e = await KeyPair25519.generate();
  final k = await _key(inst, await dh25519(e.sk, ikR), await dh25519(me.sk, ikR), await dh25519(e.sk, pkR),
      e.pk, me.pk, ikR, pkR);
  final head = Uint8List.fromList([_version, ...e.pk, ...pkR]);
  final box = await _aead.encrypt(plaintext, secretKey: k, nonce: Uint8List(12), aad: head);
  e.sk.fillRange(0, 32, 0);
  return Uint8List.fromList([...head, ...box.cipherText, ...box.mac.bytes]);
}

/// The prekey public key a blob was sealed to (to look up its private half).
Uint8List mailPrekey(List<int> blob) {
  if (blob.length < 1 + 64 + 16 || blob[0] != _version) throw MailboxException('Unreadable offline message');
  return Uint8List.fromList(blob.sublist(33, 65));
}

/// Decrypts a blob from sender [ikS]; [prekeySk] is the private half of [mailPrekey].
Future<Uint8List> openMail({required List<int> inst, required KeyPair25519 me, required List<int> ikS,
    required List<int> prekeySk, required List<int> blob}) async {
  final pkR = mailPrekey(blob);
  final e = blob.sublist(1, 33);
  final k = await _key(inst, await dh25519(me.sk, e), await dh25519(me.sk, ikS), await dh25519(prekeySk, e),
      e, ikS, me.pk, pkR);
  try {
    final pt = await _aead.decrypt(
        SecretBox(blob.sublist(65, blob.length - 16), nonce: Uint8List(12), mac: Mac(blob.sublist(blob.length - 16))),
        secretKey: k, aad: blob.sublist(0, 65));
    return Uint8List.fromList(pt);
  } on SecretBoxAuthenticationError {
    throw MailboxException('Offline message could not be verified');
  }
}
