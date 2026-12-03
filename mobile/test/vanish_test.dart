import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/ui/theme.dart';

void main() {
  final now = DateTime(2026, 12, 2, 15, 30);
  test('offline-since text', () {
    expect(sinceText(DateTime(2026, 12, 2, 9, 5), now: now), 'today 09:05');
    expect(sinceText(DateTime(2026, 12, 1, 23, 59), now: now), 'yesterday 23:59');
    expect(sinceText(DateTime(2026, 11, 20, 8, 0), now: now), '20 Nov 08:00');
    expect(sinceText(DateTime(2025, 12, 24, 8, 0), now: now), '24 Dec 2025');
  });
}
