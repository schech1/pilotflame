import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/ntfy.dart';
import 'package:pilotflame/core/store.dart';

void main() {
  test('new topic is one the hub accepts: https://host/gh-<24..64 safe chars>', () {
    final hubRule = RegExp(r'^https://[A-Za-z0-9.:-]+/gh-[A-Za-z0-9_-]{24,64}$');
    expect(hubRule.hasMatch(NtfySettings.newTopicUrl()), isTrue);
    expect(hubRule.hasMatch(NtfySettings.newTopicUrl('https://push.flame.example.com')), isTrue);
    expect(NtfySettings.newTopicUrl(), isNot(NtfySettings.newTopicUrl()));
  });

  test('push topic survives a save and is off by default', () {
    final p = ServerProfile(name: 'h', addr: 'ws://x', transport: 'local', inst: 'i', x: 'x', ed: 'e', sk: 's');
    expect(ServerProfile.fromJson(p.toJson()).msgPush, isNull);
    p.msgPush = 'https://ntfy.sh/gh-0123456789abcdef0123456789abcdef';
    expect(ServerProfile.fromJson(p.toJson()).msgPush, p.msgPush);
  });
}
