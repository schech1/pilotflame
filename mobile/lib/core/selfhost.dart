// One code configures a self-hosted Pilotflame server (see server/ in the repository):
// MQTT relay and ntfy.
//
//   pilotflame-server:2:<mqtts|wss>:<domain>:<mqtt user>:<mqtt password>
//     mqtts  own server with open ports: MQTT over TLS on 8883
//     wss    Cloudflare Tunnel: MQTT over WebSocket on 443
import 'ntfy.dart';

class SelfHost {
  final String transport, domain, user, password;
  const SelfHost(this.domain, this.user, this.password, {this.transport = 'mqtts'});

  static SelfHost parse(String code) {
    final p = code.trim().split(':');
    if (p.length != 6 || p[0] != 'pilotflame-server' || p[1] != '2') {
      throw const FormatException('Not a Pilotflame server code');
    }
    final domain = p[3].toLowerCase();
    if (!const {'mqtts', 'wss'}.contains(p[2]) ||
        !RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$').hasMatch(domain) ||
        !RegExp(r'^[A-Za-z0-9_-]{1,32}$').hasMatch(p[4]) || !RegExp(r'^[A-Za-z0-9_-]{8,64}$').hasMatch(p[5])) {
      throw const FormatException('Server code is damaged');
    }
    return SelfHost(domain, p[4], p[5], transport: p[2]);
  }

  String get code => 'pilotflame-server:2:$transport:$domain:$user:$password';
  String get mqttEndpoint =>
      transport == 'wss' ? 'wss://$user:$password@$domain/mqtt' : 'mqtts://$user:$password@$domain:8883';
  String newNtfyTopicUrl() => NtfySettings.newTopicUrl('https://$domain');
}
