import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/ntfy.dart';
import 'package:pilotflame/core/store.dart';

void main() {
  test('server and topic are shown and entered separately', () {
    expect(NtfySettings.split('https://ntfy.sh/gh-abc'), ('https://ntfy.sh', 'gh-abc'));
    expect(NtfySettings.split('https://push.example.com:8443/gh-x'), ('https://push.example.com:8443', 'gh-x'));
    expect(NtfySettings.join('ntfy.sh/', ' gh-abc '), 'https://ntfy.sh/gh-abc');
    expect(NtfySettings.join('https://push.example.com', 'gh-x'), 'https://push.example.com/gh-x');
  });

  test('HTTPS topic and token validation; optional token preserves or clears', () {
    const url = 'https://ntfy.sh/random-Topic_123';
    expect(const NtfySettings(enabled: true, url: url).validate(), isNull);
    expect(const NtfySettings(enabled: true, url: url).toJson().containsKey('token'), isFalse);
    expect(const NtfySettings(enabled: false, url: url, token: '').toJson()['token'], '');
    for (final bad in ['http://ntfy.sh/topic', 'https://user:pass@ntfy.sh/topic',
      'https://ntfy.sh/topic?token=secret', 'https://ntfy.sh/topic/json', 'https://ntfy.sh/app']) {
      expect(NtfySettings(enabled: true, url: bad).validate(), isNotNull);
    }
    expect(const NtfySettings(enabled: true, url: url, token: 'bad\r\nHeader:x').validate(), isNotNull);
    expect(NtfySettings(enabled: true, url: url, token: 'x' * 160).validate(), isNotNull);
    expect(NtfySettings(enabled: true, url: NtfySettings.newTopicUrl()).validate(), isNull);
  });
  test('subscription persists in encrypted profile format; old profiles remain readable', () {
    final old = {'name': 'test', 'addr': 'ws://localhost', 'tr': 'local', 'inst': 'i', 'x': 'x', 'ed': 'e', 'sk': 's'};
    final p = ServerProfile.fromJson(old);
    expect(p.ntfyUrl, isNull);
    expect(p.setupPending, isFalse);
    p.setupPending = true;
    expect(ServerProfile.fromJson(p.toJson()).setupPending, isTrue);
    p.ntfyUrl = 'https://ntfy.sh/random-topic';
    expect(ServerProfile.fromJson(p.toJson()).ntfyUrl, p.ntfyUrl);
    expect(p.toJson().containsKey('token'), isFalse);
  });
}
