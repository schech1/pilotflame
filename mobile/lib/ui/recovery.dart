// Offline recovery key: 32 random bytes, shown ONCE as QR + text to print.
// Derives an X25519 holder key and a holder secret for the device vault.
// Restoring: unlock with the recovery key -> device removes the lost owner ->
// new phone claims locally with the code from the device display -> re-seal.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../crypto/noise.dart';
import '../main.dart';
import '../prov/ble_unlock.dart';
import 'server.dart';
import 'theme.dart';

class RecoveryKey {
  final KeyPair25519 keyPair;
  final Uint8List secret;
  RecoveryKey(this.keyPair, this.secret);

  static Future<RecoveryKey> derive(List<int> seed) async {
    final sk = (await Sha256().hash([...utf8.encode('GH-REC-KEY-1'), ...seed])).bytes;
    final sec = (await Sha256().hash([...utf8.encode('GH-REC-SECRET-1'), ...seed])).bytes;
    return RecoveryKey(await KeyPair25519.fromSeed(sk), Uint8List.fromList(sec));
  }
}

String recoveryPayload(ServerProfile p, List<int> seed) =>
    'pilotflame-recovery:v1:${p.inst}:${p.x}:${p.ed}:${p.unlockPk}:${b64u(seed)}:${base64Url.encode(utf8.encode(p.name))}';

class RecoverySheet extends StatefulWidget {
  final ServerProfile profile;
  final Uint8List seed;
  const RecoverySheet({super.key, required this.profile, required this.seed});
  @override
  State<RecoverySheet> createState() => _RecoverySheetState();
}

class _RecoverySheetState extends State<RecoverySheet> {
  bool confirmed = false;
  @override
  Widget build(BuildContext context) {
    final payload = recoveryPayload(widget.profile, widget.seed);
    return PopScope(
      canPop: confirmed,
      child: Scaffold(
        appBar: AppBar(title: const Text('Recovery key'), automaticallyImplyLeading: false),
        body: ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
          const Hint("Print this and keep it somewhere safe. It's shown only once and lets you take back "
              'your hub if you lose this phone.'),
          const SizedBox(height: 20),
          QrBox(QrImageView(data: payload, size: 240)),
          const SizedBox(height: 12),
          SelectableText(b64u(widget.seed), textAlign: TextAlign.center, style: const TextStyle(fontFamily: 'Menlo')),
          const SizedBox(height: 12),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            value: confirmed,
            onChanged: (v) => setState(() => confirmed = v == true),
            title: const Text('I saved my recovery key'),
          ),
          const SizedBox(height: 8),
          FilledButton(onPressed: confirmed ? () => Navigator.pop(context) : null, child: const Text('Done')),
        ]),
      ),
    );
  }
}

class RecoveryRestoreScreen extends StatefulWidget {
  const RecoveryRestoreScreen({super.key});
  @override
  State<RecoveryRestoreScreen> createState() => _RecoveryRestoreScreenState();
}

class _RecoveryRestoreScreenState extends State<RecoveryRestoreScreen> {
  List<String>? parts;
  final codeCtl = TextEditingController(), nameCtl = TextEditingController();
  String? status, error;
  bool busy = false;

  Future<void> _run() async {
    final p = parts!;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      final inst = unb64u(p[2]), x = unb64u(p[3]), ed = unb64u(p[4]), unl = unb64u(p[5]), seed = unb64u(p[6]);
      if (!bytesEq(await instanceIdFor(ed), inst)) throw 'This recovery key is damaged';
      final rk = await RecoveryKey.derive(seed);
      final short = inst.sublist(0, 2).map((b) => b.toRadixString(16).padLeft(2, '0')).join().toUpperCase();
      setState(() => status = 'Unlocking your hub…');
      try {
        await BleUnlocker.unlock(shortId: short, inst: inst, unlockPk: unl, holder: rk.keyPair, secret: rk.secret);
      } on UnlockException catch (e) {
        // not advertising as locked: most likely already unlocked by an earlier attempt
        if (!'$e'.contains('not found')) rethrow;
        setState(() => status = 'Hub seems unlocked already.');
      }
      setState(() => status = 'Unlocked. Enter the code shown on your hub.');
      if (!mounted) return;
      final code = await showDialog<String>(
          context: context,
          builder: (d) => AlertDialog(
                title: const Text('Code on your hub'),
                content: Column(mainAxisSize: MainAxisSize.min, children: [
                  TextField(controller: codeCtl, keyboardType: TextInputType.number, autofocus: true),
                  const SizedBox(height: 12),
                  const Hint('Hub without a display? Press its button once and leave this empty.'),
                ]),
                actions: [FilledButton(onPressed: () => Navigator.pop(d, codeCtl.text.trim()), child: const Text('Continue'))],
              ));
      if (code == null) throw 'Cancelled';
      final addr = 'ws://pilotflame-${short.toLowerCase()}.local:8080/v1/ws';
      final name = utf8.decode(base64Url.decode(p[7]));
      final inv = Invite(addr: addr, transport: 'local', inst: inst, xPk: x, edPk: ed, name: name);
      final kp = await KeyPair25519.generate();
      HubConnection? c;
      for (var i = 0; i < 15; i++) {
        c = HubConnection(inv, kp, nameCtl.text);
        await c.connect();
        if (c.status != HubStatus.offline) break;
        await Future.delayed(const Duration(seconds: 3));
      }
      await c!.waitHello();
      final j = await c.request({'t': 'claim', 'code': code, 'name': nameCtl.text.trim()}, {'joined'});
      if (j['t'] != 'joined') throw 'Hub rejected the code';
      final os = randomBytes(32);
      final sr = await c.request({'t': 'seal', 'os': b64u(os)}, {'sealed'});
      if (sr['t'] != 'sealed') throw 'Could not secure the hub. Try again.';
      final prof = ServerProfile(name: name, addr: addr, transport: 'local', inst: p[2], x: p[3], ed: p[4],
          sk: b64u(kp.sk), role: 'owner', ownerSecret: b64u(os), unlockPk: sr['unl']);
      c.dispose();
      await store.add(prof);
      if (!mounted) return;
      Navigator.of(context)
        ..pop()
        ..push(MaterialPageRoute(builder: (_) => ServerScreen(profile: prof)));
    } catch (e) {
      setState(() => error = errorText(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Restore')),
      body: parts == null
          ? MobileScanner(onDetect: (cap) {
              final v = cap.barcodes.firstOrNull?.rawValue;
              if (v != null && v.startsWith('pilotflame-recovery:v1:') && parts == null) {
                final p = v.split(':');
                if (p.length == 8) setState(() => parts = p);
              }
            })
          : ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
              const Hint('Keep your hub nearby and this phone on the same Wi-Fi. The lost phone loses access.'),
              const SizedBox(height: 20),
              TextField(controller: nameCtl, decoration: const InputDecoration(hintText: 'Your name')),
              const SizedBox(height: 16),
              FilledButton(onPressed: busy ? null : _run, child: const Text('Restore')),
              if (status != null) Padding(padding: const EdgeInsets.only(top: 12), child: Hint(status!)),
              if (error != null) ErrorLine(error!),
            ]),
    );
  }
}
