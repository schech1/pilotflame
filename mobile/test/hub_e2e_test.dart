// Dart client <-> REAL firmware hub core (C via dev/tools/hubsim_server.py). EMULATED.
@Tags(['e2e'])
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/hub.dart';
import 'package:pilotflame/crypto/noise.dart';

void main() {
  late Process sim;
  late Map info;

  setUpAll(() async {
    final port = 18000 + DateTime.now().millisecond;
    sim = await Process.start('../.venv/bin/python', ['../dev/tools/hubsim_server.py', '--port', '$port', '--json']);
    final line = await sim.stdout.transform(utf8.decoder).transform(const LineSplitter()).first;
    info = jsonDecode(line);
  });
  tearDownAll(() => sim.kill());

  Invite inv([String? tok]) => Invite(
      addr: 'ws://127.0.0.1:${info['port']}/v1/ws', transport: 'local', inst: unb64u(info['inst']),
      xPk: unb64u(info['x']), edPk: unb64u(info['ed']), tok: tok == null ? null : unb64u(tok), name: 'sim');

  test('claim, invite, join, lease, E2E chat both ways', () async {
    final owner = HubConnection(inv(), await KeyPair25519.generate(), 'anna', isVerified: (_) => true);
    await owner.connect();
    await owner.waitHello();
    final c = await owner.request({'t': 'claim', 'code': info['claim'], 'name': 'anna'}, {'joined'});
    expect(c['t'], 'joined');
    final iv = await owner.request({'t': 'invite', 'ttl': 600}, {'invite'});
    expect(iv['t'], 'invite');

    final ben = HubConnection(inv(), await KeyPair25519.generate(), 'ben', isVerified: (_) => true);
    await ben.connect();
    await ben.waitHello();
    final j = await ben.request({'t': 'join', 'tok': iv['tok'], 'name': 'ben'}, {'joined'});
    expect(j['t'], 'joined');
    await Future.delayed(const Duration(milliseconds: 500));
    expect(owner.canSend, isTrue);
    expect(ben.canSend, isTrue);
    expect(ben.role, 'member');

    // Race two paths to the same real hub as an existing owner. A losing
    // handshake must not evict the selected member session.
    owner.addrs.add('ws://localhost:${info['port']}/v1/ws');
    await owner.reconnect();
    for (var i = 0; i < 40 && !owner.canSend; i++) {
      await Future.delayed(const Duration(milliseconds: 50));
    }
    await Future.delayed(const Duration(milliseconds: 300));
    expect(owner.canSend, isTrue);
    expect(ben.canSend, isTrue);
    await owner.sendChat(ben.myId, 'hallo ben');
    await owner.sendChat(ben.myId, 'zweite nachricht');
    for (var i = 0; i < 50 && (ben.chats[owner.myId]?.length ?? 0) < 2; i++) {
      await Future.delayed(const Duration(milliseconds: 50));
    }
    expect(ben.chats[owner.myId]!.map((m) => m.text), ['hallo ben', 'zweite nachricht']);
    await ben.sendChat(owner.myId, 'hi anna');
    for (var i = 0; i < 50 && (owner.chats[ben.myId]?.where((m) => !m.mine).length ?? 0) < 1; i++) {
      await Future.delayed(const Duration(milliseconds: 50));
    }
    expect(owner.chats[ben.myId]!.last.text, 'hi anna');

    // hub gone -> fail closed
    sim.kill();
    for (var i = 0; i < 40 && owner.status != HubStatus.offline; i++) {
      await Future.delayed(const Duration(milliseconds: 100));
    }
    expect(owner.canSend, isFalse);
    expect(owner.chats, isEmpty);
    expect(ben.chats, isEmpty);
    owner.dispose();
    ben.dispose();
    expect(() => owner.sendChat(ben.myId, 'x'), throwsA(isA<StateError>()));
  }, timeout: const Timeout(Duration(seconds: 60)));
}
