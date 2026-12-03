// ESP-IDF protocomm Security 2: SRP6a (RFC 5054 3072-bit group, SHA-512) +
// AES-256-GCM with a shared, incrementing 96-bit IV (sec_patch_ver 1).
// Mirrors esp-idf/components/protocomm/src/security/security2.c and
// crypto/srp6a/esp_srp.c (IDF v5.5.1). Verified against vectors generated with
// Espressif's reference client (dev/test_vectors/sec2_srp6a.json).
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'pb.dart';

const _nHex = 'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B2251'
    '4A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0B'
    'FF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A6916'
    '3FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E'
    '462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D22618'
    '98FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6'
    'E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B'
    '200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';
// ignore: non_constant_identifier_names
final BigInt _N = BigInt.parse(_nHex, radix: 16);
final BigInt _g = BigInt.from(5);
const _lenN = 384;

class Sec2Exception implements Exception {
  final String msg;
  Sec2Exception(this.msg);
  @override
  String toString() => msg;
}

Uint8List _bytes(BigInt v, [int? width]) {
  var hex = v.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final raw = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < raw.length; i++) {
    raw[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  if (width == null || raw.length >= width) return raw;
  return Uint8List(width)..setRange(width - raw.length, width, raw);
}

BigInt _int(List<int> b) {
  var r = BigInt.zero;
  for (final x in b) {
    r = (r << 8) | BigInt.from(x);
  }
  return r;
}

final _sha512 = Sha512();
Future<Uint8List> _h(List<List<int>> parts) async {
  final b = BytesBuilder(copy: false);
  for (final p in parts) {
    b.add(p);
  }
  return Uint8List.fromList((await _sha512.hash(b.toBytes())).bytes);
}

/// Client side of the SRP6a exchange.
class Srp6aClient {
  final String username, password;
  final BigInt a;
  late final Uint8List A; // 384 bytes, as required by the device
  Uint8List? K, _hamk;

  Srp6aClient(this.username, this.password, {BigInt? fixedA})
      : a = fixedA ?? _int(List.generate(32, (_) => Random.secure().nextInt(256))) {
    A = _bytes(_g.modPow(a, _N), _lenN);
  }

  /// returns client proof M
  Future<Uint8List> processChallenge(Uint8List salt, Uint8List bBytes) async {
    final B = _int(bBytes);
    if (B % _N == BigInt.zero) throw Sec2Exception('Invalid hub key');
    final k = _int(await _h([_bytes(_N), _bytes(_g, _lenN)]));
    final u = _int(await _h([A, _bytes(B, _lenN)]));
    if (u == BigInt.zero) throw Sec2Exception('u == 0');
    final x = _int(await _h([salt, await _h([('$username:$password').codeUnits])]));
    final v = _g.modPow(x, _N);
    var base = (B - k * v) % _N;
    if (base < BigInt.zero) base += _N;
    final S = base.modPow(a + u * x, _N);
    K = await _h([_bytes(S)]);
    final hn = await _h([_bytes(_N)]);
    final hg = await _h([_bytes(_g, _lenN)]);
    final xor = List<int>.generate(64, (i) => hn[i] ^ hg[i]);
    final M = await _h([xor, await _h([username.codeUnits]), salt, A, bBytes, K!]);
    _hamk = await _h([A, M, K!]);
    return M;
  }

  bool verifyServer(List<int> hamk) {
    if (_hamk == null || hamk.length != _hamk!.length) return false;
    var d = 0;
    for (var i = 0; i < hamk.length; i++) {
      d |= hamk[i] ^ _hamk![i];
    }
    return d == 0;
  }
}

/// Established Security-2 session: encrypts requests / decrypts responses.
class Sec2Session {
  final Uint8List _key; // first 256 bits of K
  final Uint8List _iv; // session id (8) || counter BE (4)
  final _gcm = AesGcm.with256bits();

  Sec2Session(List<int> k, List<int> nonce)
      : _key = Uint8List.fromList(k.sublist(0, 32)),
        _iv = Uint8List.fromList(nonce) {
    if (_iv.length != 12) throw Sec2Exception('Invalid session');
  }

  void _inc() {
    final bd = ByteData.sublistView(_iv);
    final c = bd.getUint32(8, Endian.big);
    if (c == 0xffffffff) throw Sec2Exception('Session expired');
    bd.setUint32(8, c + 1, Endian.big);
  }

  Future<Uint8List> encrypt(List<int> pt) async {
    final box = await _gcm.encrypt(pt, secretKey: SecretKey(_key), nonce: List.of(_iv));
    _inc();
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  Future<Uint8List> decrypt(List<int> ct) async {
    if (ct.length < 16) throw Sec2Exception('kurze Antwort');
    final box = SecretBox(ct.sublist(0, ct.length - 16), nonce: List.of(_iv), mac: Mac(ct.sublist(ct.length - 16)));
    try {
      final pt = await _gcm.decrypt(box, secretKey: SecretKey(_key));
      _inc();
      return Uint8List.fromList(pt);
    } on SecretBoxAuthenticationError {
      throw Sec2Exception('Bluetooth data was corrupted');
    }
  }

  void wipe() => _key.fillRange(0, 32, 0);
}

/// Session establishment messages (session.proto / sec2.proto)
class Sec2Handshake {
  final Srp6aClient srp;
  Sec2Handshake(String username, String password, {BigInt? fixedA}) : srp = Srp6aClient(username, password, fixedA: fixedA);

  // SessionData{ sec_ver=2 (field 2), sec2 (field 12) = Sec2Payload{ msg (1), sc0 (20) } }
  Uint8List cmd0() {
    final sc0 = PbWriter()
      ..bytes(1, srp.username.codeUnits)
      ..bytes(2, srp.A);
    final p = PbWriter()
      ..varint(1, 0)
      ..message(20, sc0.toBytes());
    return (PbWriter()
          ..varint(2, 2)
          ..message(12, p.toBytes()))
        .toBytes();
  }

  /// parse Resp0, return Cmd1
  Future<Uint8List> resp0ToCmd1(List<int> data) async {
    final sec2 = PbReader(data).msg(12);
    final sr0 = sec2?.msg(21);
    if (sec2 == null || sec2.int_(1) != 1 || sr0 == null || sr0.int_(1) != 0) {
      throw Sec2Exception('Hub refused the connection');
    }
    final m = await srp.processChallenge(sr0.bytes(3) ?? Uint8List(0), sr0.bytes(2) ?? Uint8List(0));
    final sc1 = PbWriter()..bytes(1, m);
    final p = PbWriter()
      ..varint(1, 2)
      ..message(22, sc1.toBytes());
    return (PbWriter()
          ..varint(2, 2)
          ..message(12, p.toBytes()))
        .toBytes();
  }

  /// parse Resp1 -> established session (verifies device proof = mutual auth)
  Sec2Session resp1(List<int> data) {
    final sec2 = PbReader(data).msg(12);
    final sr1 = sec2?.msg(23);
    if (sec2 == null || sec2.int_(1) != 3 || sr1 == null || sr1.int_(1) != 0) {
      throw Sec2Exception('Wrong setup code');
    }
    if (!srp.verifyServer(sr1.bytes(2) ?? Uint8List(0))) {
      throw Sec2Exception('Wrong setup code');
    }
    return Sec2Session(srp.K!, sr1.bytes(3) ?? Uint8List(0));
  }
}
