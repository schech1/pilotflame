// Minimal protobuf (proto3) wire-format encoder/decoder for the small ESP
// provisioning messages (session.proto, sec2.proto, wifi_config.proto,
// wifi_scan.proto). Only varint (0) and length-delimited (2) fields are needed.
import 'dart:typed_data';

class PbWriter {
  final _b = BytesBuilder();

  void _varint(int v) {
    var x = v;
    while (x >= 0x80) {
      _b.addByte((x & 0x7f) | 0x80);
      x >>= 7;
    }
    _b.addByte(x);
  }

  void varint(int field, int v) {
    if (v == 0) return; // proto3 default omitted
    _varint(field << 3);
    _varint(v);
  }

  void bytes(int field, List<int> v) {
    _varint((field << 3) | 2);
    _varint(v.length);
    _b.add(v);
  }

  /// embedded message (always emitted, also when empty: selects the oneof)
  void message(int field, Uint8List v) => bytes(field, v);

  Uint8List toBytes() => _b.toBytes();
}

class PbField {
  final int number, wireType;
  final int? intValue;
  final Uint8List? bytesValue;
  PbField(this.number, this.wireType, {this.intValue, this.bytesValue});
}

class PbReader {
  final Map<int, List<PbField>> fields = {};

  PbReader(List<int> data) {
    var i = 0;
    int readVarint() {
      var shift = 0, result = 0;
      while (true) {
        if (i >= data.length) throw const FormatException('truncated varint');
        final b = data[i++];
        result |= (b & 0x7f) << shift;
        if (b & 0x80 == 0) return result;
        shift += 7;
        if (shift > 63) throw const FormatException('varint too long');
      }
    }

    while (i < data.length) {
      final key = readVarint();
      final num = key >> 3, wt = key & 7;
      switch (wt) {
        case 0:
          (fields[num] ??= []).add(PbField(num, 0, intValue: readVarint()));
        case 2:
          final len = readVarint();
          if (i + len > data.length) throw const FormatException('truncated bytes');
          (fields[num] ??= []).add(PbField(num, 2, bytesValue: Uint8List.fromList(data.sublist(i, i + len))));
          i += len;
        case 5:
          i += 4;
        case 1:
          i += 8;
        default:
          throw FormatException('unsupported wire type $wt');
      }
    }
  }

  int int_(int n) => fields[n]?.first.intValue ?? 0;
  Uint8List? bytes(int n) => fields[n]?.first.bytesValue;
  PbReader? msg(int n) => bytes(n) == null ? null : PbReader(bytes(n)!);
  List<PbReader> msgs(int n) => (fields[n] ?? []).map((f) => PbReader(f.bytesValue!)).toList();
  bool has(int n) => fields.containsKey(n);
}
