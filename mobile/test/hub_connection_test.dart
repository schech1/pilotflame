import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/hub.dart';
import 'package:pilotflame/core/links.dart';
import 'package:pilotflame/crypto/noise.dart';

/// A real Noise responder with controllable transport failures, without brokers.
class TestHubLink implements FrameLink {
  final KeyPair25519 server;
  final Invite invite;
  final Future<void>? opened;
  final framesController = StreamController<Uint8List>();
  CipherState? tx, rx;
  bool respond = true, closed = false;
  int seq = 0;
  TestHubLink(this.server, this.invite, {this.opened});
  @override
  Stream<Uint8List> get frames => framesController.stream;
  @override
  Future<void> open() async { await opened; }
  @override
  Future<void> send(Uint8List frame) async {
    if (closed) throw StateError('closed');
    if (!respond) return;
    if (frame[0] == fHs1) {
      final hs = await HandshakeIK.create(initiator: false,
          prologue: [...utf8.encode('Pilotflame/1'), ...invite.inst], s: server);
      await hs.readMsg1(frame.sublist(2));
      final reply = await hs.writeMsg2(utf8.encode(jsonEncode({
        'inst': b64u(invite.inst), 'boot': b64u(List.filled(16, 7)), 'st': 'owner', 'name': 'test',
      })));
      final pair = await hs.split();
      tx = pair.$1; rx = pair.$2;
      if (!closed) framesController.add(Uint8List.fromList([fHs2, ...reply]));
    } else if (frame[0] == fData) {
      final m = jsonDecode(utf8.decode(await rx!.decrypt([], frame.sublist(1)))) as Map;
      if (m['t'] == 'lease') {
        await reply({'t': 'lease', 'c': m['c'], 'boot': b64u(List.filled(16, 7)), 'seq': ++seq, 'ttl': 15000});
      } else if (m['t'] == 'roster') {
        await reply({'t': 'roster', 'm': [{'id': b64u(List.filled(32, 1)), 'n': 'peer', 'r': 'm', 'on': true}]});
      }
    }
  }
  Future<void> reply(Map m) async {
    final f = Uint8List.fromList([fData, ...await tx!.encrypt([], utf8.encode(jsonEncode(m)))]);
    if (!closed) framesController.add(f);
  }
  @override
  Future<void> close() async {
    if (closed) return;
    closed = true;
    unawaited(framesController.close());
  }
}

Future<void> until(bool Function() check, {Duration timeout = const Duration(seconds: 2)}) async {
  final watch = Stopwatch()..start();
  while (!check()) {
    if (watch.elapsed > timeout) fail('condition timed out');
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}

void main() {
  late KeyPair25519 server, me;
  late Invite inv;
  final links = <TestHubLink>[];
  setUp(() async {
    server = await KeyPair25519.generate();
    me = await KeyPair25519.generate();
    final ed = Uint8List.fromList(List.filled(32, 4));
    inv = Invite(addr: 'ws://esp/v1/ws', transport: 'local', inst: await instanceIdFor(ed),
        xPk: server.pk, edPk: ed);
    links.clear();
  });

  HubConnection connection({List<String>? addrs, Future<void>? localOpen}) => HubConnection(inv, me, 'me',
      addrs: addrs, linkFactory: (addr, endpoint, inst, x, ed) async {
        final l = TestHubLink(server, inv, opened: linkKind(addr) == 'local' ? localOpen : null);
        links.add(l);
        return l;
      });

  test('MQTT authenticates without waiting for a stalled local network', () async {
    final gate = Completer<void>();
    final c = connection(addrs: [inv.addr, 'mqtt:mqtts://broker:8883'], localOpen: gate.future);
    addTearDown(c.dispose);
    await c.connect().timeout(const Duration(seconds: 2));
    await until(() => c.canSend);
    expect(c.transportKind, 'mqtt');
    expect(links.first.closed, isTrue);
    gate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(c.status, HubStatus.online);
    expect(c.transportKind, 'mqtt');
  });

  test('transport disconnect immediately wipes chats, members and pending requests', () async {
    final c = connection();
    c.autoReconnect = false;
    addTearDown(c.dispose);
    await c.connect();
    await until(() => c.canSend && c.roster.isNotEmpty);
    c.chats['peer'] = [ChatMessage('peer', 'secret', true)];
    final pending = c.request({'t': 'unanswered'}, {'answer'});
    await links.single.close();
    await until(() => c.status == HubStatus.offline);
    expect((await pending)['t'], 'disconnected');
    expect(c.chats, isEmpty);
    expect(c.roster, isEmpty);
    expect(c.canSend, isFalse);
    await expectLater(c.waitHello(), throwsStateError);
  });

  test('silent ESP power loss wipes chats within the response deadline', () async {
    final c = connection();
    c.autoReconnect = false;
    addTearDown(c.dispose);
    await c.connect();
    await until(() => c.canSend);
    c.chats['peer'] = [ChatMessage('peer', 'secret', true)];
    links.single.respond = false; // MQTT remains connected, ESP stops answering
    final sw = Stopwatch()..start();
    await until(() => c.status == HubStatus.offline,
        timeout: HubConnection.responseTimeout + const Duration(seconds: 1));
    expect(sw.elapsed, lessThan(const Duration(seconds: 7)));
    expect(c.chats, isEmpty);
    expect(c.canSend, isFalse);
  });

  test('reconnect accepts sequence one from a new session and clears stale hello', () async {
    final c = connection();
    c.autoReconnect = false;
    addTearDown(c.dispose);
    await c.connect();
    await until(() => c.canSend);
    await c.reconnect();
    await until(() => c.canSend);
    expect(links.length, 2);
    expect(links.first.closed, isTrue);
    expect(c.lease.lastSeq, 1);
    expect(c.events.where((e) => e['t'] == 'hello').length, 1);
  });

  test('failed attempts keep retrying and disposal cancels late opens', () async {
    var attempts = 0;
    final c = HubConnection(inv, me, 'me', linkFactory: (a, e, i, x, ed) async {
      if (++attempts == 1) throw StateError('offline');
      final l = TestHubLink(server, inv);
      links.add(l);
      return l;
    });
    addTearDown(c.dispose);
    await c.connect();
    expect(c.status, HubStatus.offline);
    await until(() => c.canSend, timeout: const Duration(seconds: 3));
    expect(attempts, 2);
    final gate = Completer<void>();
    final pending = connection(localOpen: gate.future);
    final connecting = pending.connect();
    await Future<void>.delayed(const Duration(milliseconds: 10));
    pending.dispose();
    gate.complete();
    await connecting;
    expect(pending.status, HubStatus.offline);
    expect(links.last.closed, isTrue);
  });
}
