import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../crypto/noise.dart';
import '../main.dart';
import 'server.dart';
import 'theme.dart';

class JoinScreen extends StatefulWidget {
  final bool scan;
  final String? link;
  const JoinScreen({super.key, required this.scan, this.link});
  @override
  State<JoinScreen> createState() => _JoinScreenState();
}

class _JoinScreenState extends State<JoinScreen> {
  final linkCtl = TextEditingController(), nameCtl = TextEditingController();
  Invite? invite;
  String? error, status;
  bool busy = false, handled = false;

  @override
  void initState() {
    super.initState();
    if (widget.link != null) {
      handled = true;
      _parse(widget.link!);
    }
  }

  Future<void> _parse(String text) async {
    try {
      final inv = await Invite.parse(text);
      if (inv.tok == null) throw const FormatException('This invite has no access code');
      setState(() {
        invite = inv;
        error = null;
      });
    } catch (e) {
      handled = false;
      setState(() => error = 'Invalid invite. ${errorText(e)}');
    }
  }

  Future<void> _join() async {
    final inv = invite!;
    setState(() {
      busy = true;
      error = null;
      status = 'Connecting to ${inv.name}…';
    });
    HubConnection? c;
    try {
      // fresh identity per server: no linkability between independent groups
      final kp = await KeyPair25519.generate();
      c = HubConnection(inv, kp, nameCtl.text.trim(), appUnlocked: () => appLock.isUnlocked);
      await c.connect();
      if (c.status == HubStatus.offline) throw 'Hub unreachable. Is it on and unlocked?';
      await c.waitHello();
      var r = await c.request({'t': 'join', 'tok': b64u(inv.tok!), 'name': nameCtl.text.trim()}, {'joined', 'pending'});
      if (r['t'] == 'pending') {
        setState(() => status = 'Waiting for the owner to approve…');
        r = await c.onEvent.firstWhere((e) => e['t'] == 'joined' || e['t'] == 'err').timeout(const Duration(minutes: 2));
      }
      if (r['t'] != 'joined') throw 'Invite expired or already used.';
      final p = ServerProfile(name: inv.name.isNotEmpty ? inv.name : c.serverName, addr: inv.addr,
          transport: inv.transport, inst: b64u(inv.inst), x: b64u(inv.xPk), ed: b64u(inv.edPk), sk: b64u(kp.sk),
          role: c.role);
      c.dispose();
      await store.add(p);
      if (!mounted) return;
      Navigator.of(context)
        ..pop()
        ..push(MaterialPageRoute(builder: (_) => ServerScreen(profile: p)));
    } catch (e) {
      c?.dispose();
      setState(() {
        error = errorText(e);
        busy = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Join')),
      body: SafeArea(
        child: invite == null
            ? (widget.scan
                ? Column(children: [
                    Expanded(child: MobileScanner(onDetect: (cap) {
                      final v = cap.barcodes.firstOrNull?.rawValue;
                      if (v != null && !handled && v.startsWith('pilotflame://')) {
                        handled = true;
                        _parse(v);
                      }
                    })),
                    if (error != null) Padding(padding: const EdgeInsets.all(16), child: ErrorLine(error!)),
                  ])
                : ListView(padding: const EdgeInsets.all(16), children: [
                    TextField(controller: linkCtl, maxLines: 4, autocorrect: false, enableSuggestions: false,
                        decoration: const InputDecoration(hintText: 'Paste invite link')),
                    const SizedBox(height: 12),
                    FilledButton(onPressed: () => _parse(linkCtl.text), child: const Text('Continue')),
                    if (error != null) ErrorLine(error!),
                  ]))
            : ListView(padding: const EdgeInsets.all(16), children: [
                const SizedBox(height: 8),
                Text(invite!.name, style: Theme.of(context).textTheme.headlineSmall),
                const SizedBox(height: 24),
                TextField(controller: nameCtl, decoration: const InputDecoration(hintText: 'Your name')),
                const SizedBox(height: 16),
                FilledButton(onPressed: busy ? null : _join, child: const Text('Join')),
                if (status != null) Padding(padding: const EdgeInsets.only(top: 12), child: Hint(status!)),
                if (error != null) ErrorLine(error!),
              ]),
      ),
    );
  }
}
