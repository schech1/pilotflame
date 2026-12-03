import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/prov/ble_prov.dart';
import 'package:pilotflame/prov/sec2.dart';

class ResetProvisioner extends BleProvisioner {
  final restored = Completer<void>();
  bool reconnectCalled = false;
  @override
  Future<void> ensureConnected() => restored.future;
  @override
  Future<void> reconnect() async {
    reconnectCalled = true;
    throw Sec2Exception('Setup erneut öffnen');
  }
}

void main() {
  test('disconnected setup reports lost connection, not missing firmware', () async {
    await expectLater(BleProvisioner().ghConfig({}), throwsA(isA<Sec2Exception>()
        .having((e) => e.toString(), 'message', contains('Bluetooth connection lost'))));
  });
  test('configuration waits for reconnection before checking reset endpoint cache', () async {
    final p = ResetProvisioner();
    final request = p.ghConfig({});
    expect(p.reconnectCalled, isFalse);
    final result = expectLater(request, throwsA(isA<Sec2Exception>()
        .having((e) => e.toString(), 'message', contains('Setup erneut öffnen'))));
    p.restored.complete();
    await result;
    expect(p.reconnectCalled, isTrue);
  });
}
