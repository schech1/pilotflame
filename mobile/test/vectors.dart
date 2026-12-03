import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

List<Map<String, dynamic>> loadVectors(String name) {
  final f = File('../dev/test_vectors/$name');
  return (jsonDecode(f.readAsStringSync()) as List).cast<Map<String, dynamic>>();
}

Uint8List hex(String s) =>
    Uint8List.fromList(List.generate(s.length ~/ 2, (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16)));
