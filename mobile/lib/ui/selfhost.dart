import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../core/selfhost.dart';
import '../main.dart';
import 'theme.dart';

/// One step: scan or paste the code printed by server/setup.sh.
class SelfHostScreen extends StatefulWidget {
  const SelfHostScreen({super.key});
  @override
  State<SelfHostScreen> createState() => _SelfHostScreenState();
}

class _SelfHostScreenState extends State<SelfHostScreen> {
  final code = TextEditingController();
  bool scanning = false;
  String? error;

  Future<void> _use(String text) async {
    try {
      final s = SelfHost.parse(text);
      await store.setSelfHost(s);
      if (mounted) setState(() { scanning = false; error = null; code.clear(); });
    } catch (e) {
      if (mounted) setState(() => error = errorText(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Self-hosted server')),
      body: ListenableBuilder(
        listenable: store,
        builder: (context, _) {
          final s = store.selfHost;
          return ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
            if (s != null) ...[
              Card(child: ListTile(
                leading: Icon(Icons.dns_rounded, color: okColor(context)),
                title: Text(s.domain),
                subtitle: Text(s.transport == 'wss' ? 'Relay and notifications via Cloudflare Tunnel' : 'Relay and notifications'),
              )),
              const SizedBox(height: 12),
              const Hint('New hubs use this server. For an existing hub, open it and choose '
                  'Internet access > My server.'),
              const SizedBox(height: 20),
              OutlinedButton(onPressed: () => store.setSelfHost(null), child: const Text('Stop using this server')),
            ] else ...[
              const Hint('Run server/setup.sh on your server and scan the code it prints. '
                  'One code sets up the relay and notifications.'),
              const SizedBox(height: 20),
              if (scanning)
                SizedBox(
                  height: 280,
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(16),
                    child: MobileScanner(onDetect: (cap) {
                      final v = cap.barcodes.firstOrNull?.rawValue;
                      if (v != null && v.startsWith('pilotflame-server:')) _use(v);
                    }),
                  ),
                )
              else
                FilledButton.icon(
                  onPressed: () => setState(() => scanning = true),
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: const Text('Scan code'),
                ),
              const SizedBox(height: 16),
              TextField(
                controller: code,
                autocorrect: false,
                enableSuggestions: false,
                decoration: const InputDecoration(hintText: 'or paste pilotflame-server:2:…'),
                onSubmitted: _use,
              ),
              const SizedBox(height: 12),
              TextButton(onPressed: () => _use(code.text), child: const Text('Use this server')),
            ],
            if (error != null) ErrorLine(error!),
          ]);
        },
      ),
    );
  }
}
