import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/ui/verify.dart';

void main() {
  test('own verify code carries only hub and key, and parses back', () {
    final c = myVerifyCode('INST', 'KEY');
    expect(c, 'pilotflame-verify:INST:KEY');
    expect(parseVerifyCode(c), ('INST', 'KEY'));
    for (final bad in ['pilotflame-verify:INST', 'pilotflame-verify:INST:KEY:OTHER', 'pilotflame-verify::KEY', 'https://x', 'pilotflame-server:2:a']) {
      expect(parseVerifyCode(bad), isNull);
    }
  });
}
