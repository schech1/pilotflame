// Owner: how members reach the hub from anywhere (outbound relay, no port
// forwarding). Always on: either the owner's own server ("Private relay") or
// public relays. Changing it is only possible on the hub's local network.
import 'package:flutter/material.dart';

import '../core/hub.dart';
import '../core/links.dart';
import '../core/store.dart';
import '../main.dart';
import 'selfhost.dart';
import 'theme.dart';

/// UI modes: 'self' (own server, MQTT), 'mqtt' / 'nostr' (public relays).
String tunnelWireMode(String uiMode) => uiMode == 'self' ? 'mqtt' : uiMode;
String tunnelEndpoints(String uiMode, TextEditingController ep) => uiMode == 'self'
    ? store.selfHost!.mqttEndpoint
    : ep.text.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).join(',');

/// Default for a new hub: the own server if one is set up, else public MQTT.
String defaultTunnelMode() => store.selfHost != null ? 'self' : 'mqtt';

/// Mode shown for a saved relay address. A relay with a password is a private one.
String tunnelModeOf(String? remote) {
  if (remote == null || linkKind(remote) == 'local') return defaultTunnelMode();
  final eps = endpointsOf(remote);
  if (eps.any((e) => Uri.tryParse(e)?.userInfo.isNotEmpty ?? false)) return 'self';
  return linkKind(remote);
}

String tunnelLabel(String? remote) => switch (remote == null ? '' : tunnelModeOf(remote)) {
      '' => 'Not set',
      'self' => 'Private relay',
      'nostr' => 'Public relay (Nostr)',
      _ => 'Public relay (MQTT)',
    };

class TunnelPicker extends StatelessWidget {
  final String mode;
  final TextEditingController endpoints;
  final ValueChanged<String> onMode;
  final bool enabled;
  const TunnelPicker({super.key, required this.mode, required this.endpoints, required this.onMode, this.enabled = true});

  Future<void> _pickSelf(BuildContext context) async {
    if (store.selfHost == null) {
      await Navigator.push(context, MaterialPageRoute(builder: (_) => const SelfHostScreen()));
      if (store.selfHost == null) return;
    }
    onMode('self');
  }

  void _pickPublic(String provider) {
    endpoints.text = provider == 'nostr' ? defaultNostrEndpoints : defaultMqttEndpoints;
    onMode(provider);
  }

  @override
  Widget build(BuildContext context) {
    final public = mode != 'self';
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SegmentedButton<bool>(
        segments: const [
          ButtonSegment(value: false, label: Text('My server')),
          ButtonSegment(value: true, label: Text('Public relays')),
        ],
        selected: {public},
        onSelectionChanged: enabled
            ? (s) => s.first ? (public ? null : _pickPublic('mqtt')) : _pickSelf(context)
            : null,
      ),
      const SizedBox(height: 8),
      Hint(public
          ? 'Public servers carry your encrypted traffic. They see when you are online, never what you write.'
          : store.selfHost == null
              ? 'Connect your own server first.'
              : 'Your own server (${store.selfHost!.domain}) carries the encrypted traffic.'),
      if (public)
        Theme(
          data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
          child: ExpansionTile(
            tilePadding: EdgeInsets.zero,
            title: const Text('Advanced'),
            children: [
              SegmentedButton<String>(
                segments: const [
                  ButtonSegment(value: 'mqtt', label: Text('MQTT')),
                  ButtonSegment(value: 'nostr', label: Text('Nostr')),
                ],
                selected: {mode},
                onSelectionChanged: enabled ? (s) => _pickPublic(s.first) : null,
              ),
              const SizedBox(height: 12),
              TextField(
                controller: endpoints,
                enabled: enabled,
                maxLines: 3,
                autocorrect: false,
                decoration: const InputDecoration(labelText: 'Servers', helperText: 'Comma-separated, TLS only'),
              ),
              const SizedBox(height: 8),
            ],
          ),
        ),
    ]);
  }
}

class TunnelScreen extends StatefulWidget {
  final ServerProfile profile;
  final HubConnection conn;
  /// Opens the invite sheet after a change (members need a new invite).
  final VoidCallback? onInvite;
  const TunnelScreen({super.key, required this.profile, required this.conn, this.onInvite});
  @override
  State<TunnelScreen> createState() => _TunnelScreenState();
}

class _TunnelScreenState extends State<TunnelScreen> {
  late String mode;
  final ep = TextEditingController();
  String? msg;
  bool busy = false;

  @override
  void initState() {
    super.initState();
    final remote = widget.profile.remote;
    mode = tunnelModeOf(remote);
    ep.text = remote != null && mode != 'self'
        ? endpointsOf(remote).join(',')
        : (mode == 'nostr' ? defaultNostrEndpoints : defaultMqttEndpoints);
  }

  @override
  void dispose() {
    ep.dispose();
    super.dispose();
  }

  bool get _local => widget.conn.canSend && widget.conn.transportKind == 'local';

  Future<void> _save() async {
    setState(() {
      busy = true;
      msg = null;
    });
    try {
      final wire = tunnelWireMode(mode);
      final eps = tunnelEndpoints(mode, ep);
      final before = widget.profile.remote;
      final r = await widget.conn.request({'t': 'cfg', 'tun': wire, 'tun_ep': eps}, {'cfg'});
      if (r['ok'] != true) throw 'Hub rejected these servers. Use mqtts:// or wss:// addresses.';
      widget.profile.remote = '$wire:$eps';
      await store.save();
      widget.conn.addrs
        ..clear()
        ..addAll(widget.profile.addresses);
      final reboot = r['reboot_required'] == true;
      if (!reboot) await widget.conn.reconnect();
      if (!mounted) return;
      setState(() => msg = reboot ? 'Saved. Restart your hub to apply.' : 'Saved.');
      if (before != widget.profile.remote && widget.onInvite != null) await _askInvite();
    } catch (e) {
      if (mounted) setState(() => msg = errorText(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _askInvite() async {
    final invite = await showDialog<bool>(
        context: context,
        builder: (d) => AlertDialog(
              title: const Text('Send new invites'),
              content: const Text('Members who joined before this change can no longer reach the hub. '
                  'Send each of them a new invite.'),
              actions: [
                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Later')),
                FilledButton(onPressed: () => Navigator.pop(d, true), child: const Text('Create invite')),
              ],
            ));
    if (invite == true && mounted) {
      Navigator.pop(context);
      widget.onInvite!();
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Internet access')),
      body: ListenableBuilder(
        listenable: Listenable.merge([widget.conn, store]),
        builder: (context, _) => ListView(padding: const EdgeInsets.all(16), children: [
          if (!_local) ...[
            const LocalOnlyNotice(),
            const SizedBox(height: 16),
          ],
          TunnelPicker(mode: mode, endpoints: ep, enabled: _local && !busy, onMode: (m) => setState(() => mode = m)),
          const SizedBox(height: 16),
          FilledButton(
              onPressed: busy || !_local || (mode == 'self' && store.selfHost == null) ? null : _save,
              child: const Text('Save')),
          if (msg != null) Padding(padding: const EdgeInsets.only(top: 12), child: Hint(msg!)),
        ]),
      ),
    );
  }
}

/// Owner settings change only from the hub's own network.
class LocalOnlyNotice extends StatelessWidget {
  const LocalOnlyNotice({super.key});
  @override
  Widget build(BuildContext context) => Card(
        color: lockedColor(context).withValues(alpha: 0.10),
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Row(children: [
            Icon(Icons.wifi_rounded, color: lockedColor(context)),
            const SizedBox(width: 12),
            const Expanded(child: Text('Join the same Wi-Fi as your hub to change these settings.')),
          ]),
        ),
      );
}
