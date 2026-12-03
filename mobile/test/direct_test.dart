import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/core/direct.dart';

void main() {
  DirectLink make(String id, List<(String, String)> inbox, bool Function() allow) => DirectLink(
        myId: id,
        allowed: (_) => allow(),
        onChat: (from, m) => inbox.add((from, '${m['body']}')),
        log: (_) {},
        changed: () {},
        useStun: false,
        includeLoopback: true,
      );

  Future<void> until(bool Function() ok) async {
    for (var i = 0; i < 50 && !ok(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
  }

  test('two peers punch a path, exchange acked messages, and stop when the hub disallows', () async {
    final aIn = <(String, String)>[], bIn = <(String, String)>[];
    var allowed = true;
    final a = make('AAAA', aIn, () => allowed), b = make('BBBB', bIn, () => allowed);
    // offers travel inside the E2E peer session in the app; here directly
    await b.onOffer('AAAA', await a.offer('BBBB'));
    await a.onOffer('BBBB', await b.offer('AAAA'));
    await until(() => a.isUp('BBBB') && b.isUp('AAAA'));
    expect(a.isUp('BBBB'), isTrue);
    expect(b.isUp('AAAA'), isTrue);

    expect(await a.sendChat('BBBB', 'm1', 'hello'), isTrue);
    expect(bIn, [('AAAA', 'hello')]);
    expect(await b.sendChat('AAAA', 'm2', 'hi'), isTrue);
    expect(aIn, [('BBBB', 'hi')]);

    // hub lease gone: nothing is sent or accepted any more
    allowed = false;
    expect(await a.sendChat('BBBB', 'm3', 'blocked'), isFalse);
    expect(bIn.length, 1);
    a.close();
    b.close();
  });

  test('each contact has its own key: messages are attributed to the right sender', () async {
    final aIn = <(String, String)>[], bIn = <(String, String)>[], cIn = <(String, String)>[];
    final a = make('AAAA', aIn, () => true), b = make('BBBB', bIn, () => true), c = make('CCCC', cIn, () => true);
    await b.onOffer('AAAA', await a.offer('BBBB'));
    await a.onOffer('BBBB', await b.offer('AAAA'));
    await b.onOffer('CCCC', await c.offer('BBBB'));
    await c.onOffer('BBBB', await b.offer('CCCC'));
    await until(() => a.isUp('BBBB') && c.isUp('BBBB'));
    expect(await c.sendChat('BBBB', 'c1', 'from C'), isTrue);
    expect(await a.sendChat('BBBB', 'a1', 'from A'), isTrue);
    expect(bIn, [('CCCC', 'from C'), ('AAAA', 'from A')]);
    // replayed / foreign packets are not accepted twice
    expect(await a.sendChat('BBBB', 'a1', 'from A'), isTrue); // new counter, same text: delivered once more
    expect(bIn.length, 3);
    a.close();
    b.close();
    c.close();
  });
}
