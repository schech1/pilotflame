// Offline message through the REAL firmware hub core (C via dev/tools/hubsim_server.py). EMULATED.
@Tags(['e2e'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/hub.dart';
import 'package:pilotflame/crypto/noise.dart';

void main() {
  late Process sim;
  late Map info;
  final simOut = <Map>[]; // later lines: pushes the hub hands to ntfy

  setUp(() async {
    final port = 19000 + DateTime.now().millisecond;
    sim = await Process.start('../.venv/bin/python', ['../dev/tools/hubsim_server.py', '--port', '$port', '--json', '--mailbox']);
    simOut.clear();
    final first = Completer<String>();
    sim.stdout.transform(utf8.decoder).transform(const LineSplitter()).listen((l) {
      if (!first.isCompleted) {
        first.complete(l);
      } else {
        simOut.add(jsonDecode(l));
      }
    });
    info = jsonDecode(await first.future);
  });
  tearDown(() => sim.kill());

  Invite inv() => Invite(addr: 'ws://127.0.0.1:${info['port']}/v1/ws', transport: 'local', inst: unb64u(info['inst']),
      xPk: unb64u(info['x']), edPk: unb64u(info['ed']), name: 'sim');

  Future<void> until(bool Function() ok, [int tries = 80]) async {
    for (var i = 0; i < tries && !ok(); i++) {
      await Future.delayed(const Duration(milliseconds: 50));
    }
  }

  // phone-side prekey store, as Store does it (kept across app restarts)
  final benPrekeys = <String, Uint8List>{};
  void wireMailbox(HubConnection c, Map<String, Uint8List> keys) {
    // mailboxAllowed comes from the hub's roster (group rule), not from here
    c.freshPrekeys = () async {
      final out = <String>[];
      for (var i = 0; i < 5; i++) {
        final kp = await KeyPair25519.generate();
        keys[b64u(kp.pk)] = kp.sk;
        out.add(b64u(kp.pk));
      }
      return out;
    };
    c.prekeySecret = (pub) => keys[pub] == null ? null : Uint8List.fromList(keys[pub]!);
    c.usePrekey = (pub) async => keys.remove(pub);
  }

  test('message for an offline contact waits on the hub and arrives when they return', () async {
    final owner = HubConnection(inv(), await KeyPair25519.generate(), 'anna', isVerified: (_) => true);
    wireMailbox(owner, {});
    await owner.connect();
    await owner.waitHello();
    expect((await owner.request({'t': 'claim', 'code': info['claim'], 'name': 'anna'}, {'joined'}))['t'], 'joined');
    final iv = await owner.request({'t': 'invite', 'ttl': 600}, {'invite'});

    final benKey = await KeyPair25519.generate();
    var ben = HubConnection(inv(), benKey, 'ben', isVerified: (_) => true);
    wireMailbox(ben, benPrekeys);
    const benTopic = 'https://ntfy.sh/gh-0123456789abcdef0123456789abcdef';
    ben.pushTarget = () => benTopic;
    final pushOk = ben.onEvent.firstWhere((e) => e['t'] == 'push_ok').timeout(const Duration(seconds: 10));
    await ben.connect();
    await ben.waitHello();
    expect((await ben.request({'t': 'join', 'tok': iv['tok'], 'name': 'ben'}, {'joined'}))['t'], 'joined');
    await until(() => ben.canSend && benPrekeys.length == 5);
    expect(benPrekeys.length, 5, reason: 'ben published one-time prekeys');
    await pushOk; // ben's topic registered with the first lease

    // ben closes the app
    ben.autoReconnect = false;
    ben.dispose();
    await until(() => owner.roster.any((m) => m.id == benKey.pk.b64 && !m.online), 200);
    expect(owner.roster.firstWhere((m) => m.id == b64u(benKey.pk)).online, isFalse);

    await owner.sendChat(b64u(benKey.pk), 'see you later');
    final sent = owner.chats[b64u(benKey.pk)]!.single;
    expect(sent.queued, isTrue);
    expect(owner.connLog.any((l) => l.contains('msg → mailbox (queued)')), isTrue);
    // the hub pushes ben's topic, and nothing else: no sender, no content
    await until(() => simOut.isNotEmpty);
    expect(simOut, [{'push': benTopic}]);

    // ben opens the app again: the hub hands the message over with the first lease
    ben = HubConnection(inv(), benKey, 'ben', isVerified: (_) => true);
    wireMailbox(ben, benPrekeys);
    await ben.connect();
    await until(() => (ben.chats[owner.myId]?.isNotEmpty ?? false));
    expect(ben.chats[owner.myId]!.single.text, 'see you later');
    expect(benPrekeys.length, 5 + 5 - 1, reason: 'used prekey deleted, fresh ones added');
    await until(() => !sent.queued, 120);
    expect(sent.queued, isFalse, reason: 'cleared by ben\'s delivery receipt');
    expect(sent.state, MsgState.delivered);

    owner.dispose();
    ben.dispose();
  }, timeout: const Timeout(Duration(seconds: 60)));

  test('after a contact reconnects, messages reach them (stale peer keys are dropped)', () async {
    final owner = HubConnection(inv(), await KeyPair25519.generate(), 'anna', isVerified: (_) => true);
    wireMailbox(owner, {});
    await owner.connect();
    await owner.waitHello();
    expect((await owner.request({'t': 'claim', 'code': info['claim'], 'name': 'anna'}, {'joined'}))['t'], 'joined');
    final iv2 = await owner.request({'t': 'invite', 'ttl': 600}, {'invite'});

    final benKey = await KeyPair25519.generate();
    final keys = <String, Uint8List>{};
    var ben = HubConnection(inv(), benKey, 'ben', isVerified: (_) => true);
    wireMailbox(ben, keys);
    await ben.connect();
    await ben.waitHello();
    await ben.request({'t': 'join', 'tok': iv2['tok'], 'name': 'ben'}, {'joined'});
    final benId = b64u(benKey.pk);
    await until(() => owner.canSend && ben.canSend && owner.roster.any((m) => m.id == benId && m.online), 200);

    // online chat establishes a peer session on both sides
    await owner.sendChat(benId, 'hi');
    await until(() => ben.chats[owner.myId]?.isNotEmpty ?? false);
    expect(ben.chats[owner.myId]!.single.text, 'hi');

    // timestamp from the sender, delivery receipt, then read receipt
    final hi = owner.chats[benId]!.single;
    expect(ben.chats[owner.myId]!.single.at.difference(hi.at).inSeconds.abs(), lessThanOrEqualTo(1));
    expect(ben.chats[owner.myId]!.single.id, hi.id);
    await until(() => hi.state == MsgState.delivered, 120);
    expect(hi.state, MsgState.delivered);
    expect(ben.hasUnread(owner.myId), isTrue);
    ben.markRead(owner.myId);
    expect(ben.hasUnread(owner.myId), isFalse);
    await until(() => hi.state == MsgState.read, 120);
    expect(hi.state, MsgState.read);

    // read receipts off: delivered only
    ben.readReceipts = false;
    await owner.sendChat(benId, 'quiet');
    final quiet = owner.chats[benId]!.last;
    await until(() => quiet.state == MsgState.delivered, 120);
    ben.markRead(owner.myId);
    await Future.delayed(const Duration(milliseconds: 800));
    expect(quiet.state, MsgState.delivered);
    ben.readReceipts = true;

    // ben's app restarts: its peer keys are gone
    ben.autoReconnect = false;
    ben.dispose();
    ben = HubConnection(inv(), benKey, 'ben', isVerified: (_) => true);
    wireMailbox(ben, keys);
    await ben.connect();
    await until(() => owner.canSend && ben.canSend && owner.roster.any((m) => m.id == benId && m.online), 200);

    await owner.sendChat(benId, 'are you back?');
    await until(() => ben.chats[owner.myId]?.any((c) => c.text == 'are you back?') ?? false, 120);
    expect(ben.chats[owner.myId]?.map((c) => c.text), contains('are you back?'));

    owner.dispose();
    ben.dispose();
  }, timeout: const Timeout(Duration(seconds: 60)));
}

extension on Uint8List {
  String get b64 => b64u(this);
}
