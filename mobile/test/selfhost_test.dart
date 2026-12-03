import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/selfhost.dart';

void main() {
  const pw = '0123456789abcdef0123';

  test('own server: MQTT over TLS', () {
    final s = SelfHost.parse('pilotflame-server:2:mqtts:flame.example.com:pilotflame:$pw');
    expect(s.mqttEndpoint, 'mqtts://pilotflame:$pw@flame.example.com:8883');
    expect(Uri.parse(s.mqttEndpoint).userInfo, 'pilotflame:$pw');
    expect(SelfHost.parse(s.code).mqttEndpoint, s.mqttEndpoint);
    expect(s.newNtfyTopicUrl(), startsWith('https://flame.example.com/gh-'));
  });

  test('Cloudflare Tunnel: MQTT over WebSocket on 443', () {
    final s = SelfHost.parse('pilotflame-server:2:wss:Flame.Example.com:pilotflame:$pw');
    expect(s.mqttEndpoint, 'wss://pilotflame:$pw@flame.example.com/mqtt');
    final u = Uri.parse(s.mqttEndpoint);
    expect((u.scheme, u.hasPort, u.path), ('wss', false, '/mqtt')); // default 443
    expect(s.newNtfyTopicUrl(), startsWith('https://flame.example.com/gh-'));
  });

  test('damaged or foreign codes are rejected', () {
    for (final bad in ['pilotflame-server:3:wss:a.b:u:pppppppp', 'pilotflame-server:2:ws:a.b:u:pppppppp',
        'pilotflame-server:2:wss:localhost:u:pppppppp', 'pilotflame-server:2:wss:a.b:u:short',
        'pilotflame-server:1:a.b:u:pppppppp', 'ghosthub-server:2:mqtts:a.b:u:pppppppp', 'https://evil']) {
      expect(() => SelfHost.parse(bad), throwsFormatException, reason: bad);
    }
  });
}
