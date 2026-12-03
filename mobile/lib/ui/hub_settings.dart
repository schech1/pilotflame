// Owner only: everything that configures the hub itself. Changes need the
// hub's local network (the hub refuses admin commands over a relay).
import 'package:flutter/material.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../main.dart';
import 'change_wifi.dart';
import 'notifications.dart';
import 'theme.dart';
import 'tunnel.dart';

class HubSettingsScreen extends StatefulWidget {
  final ServerProfile profile;
  final HubConnection conn;
  final VoidCallback onInvite;
  const HubSettingsScreen({super.key, required this.profile, required this.conn, required this.onInvite});
  @override
  State<HubSettingsScreen> createState() => _HubSettingsScreenState();
}

class _HubSettingsScreenState extends State<HubSettingsScreen> {
  List<String>? wifi; // null until loaded (or old firmware)
  String wifiCur = '';
  int wifiMax = 3;
  bool? mbox;
  bool busy = false, loadedOnce = false;
  String? msg;

  HubConnection get c => widget.conn;
  bool get _local => c.canSend && c.transportKind == 'local';

  @override
  void initState() {
    super.initState();
    c.addListener(_maybeLoad);
    WidgetsBinding.instance.addPostFrameCallback((_) => _maybeLoad());
  }

  @override
  void dispose() {
    c.removeListener(_maybeLoad);
    super.dispose();
  }

  void _maybeLoad() {
    if (mounted && _local && !loadedOnce && !busy) _cfg({});
  }

  /// Sends a cfg request (empty = read) and takes the hub's current state.
  Future<bool> _cfg(Map<String, dynamic> change, {String? done}) async {
    setState(() {
      busy = true;
      msg = null;
    });
    try {
      final r = await c.request({'t': 'cfg', ...change}, {'cfg'});
      if (r['t'] != 'cfg') throw 'The hub did not answer.';
      if (!mounted) return false;
      setState(() {
        loadedOnce = true;
        wifi = r['wifi'] is List ? (r['wifi'] as List).cast<String>() : null;
        wifiCur = r['wifi_cur'] as String? ?? '';
        wifiMax = (r['wifi_max'] as num?)?.toInt() ?? 3;
        mbox = r['mbox'] is bool ? r['mbox'] as bool : null;
      });
      if (r['ok'] != true) {
        throw switch (r['e']) {
          'wifi_in_use' => 'The hub is using this network right now.',
          'bad_wifi' => 'Check the name and password (8 to 64 characters).',
          _ => 'The hub could not save this.',
        };
      }
      if (done != null && mounted) setState(() => msg = done);
      return true;
    } catch (e) {
      if (mounted) setState(() => msg = errorText(e));
      return false;
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _addWifi() async {
    final ssid = TextEditingController(), pass = TextEditingController();
    final ok = await showDialog<bool>(
        context: context,
        builder: (d) => AlertDialog(
              title: const Text('Add Wi-Fi'),
              content: Column(mainAxisSize: MainAxisSize.min, children: [
                const Hint('For a place you take the hub to. It joins this network when it is in range. '
                    '2.4 GHz only.'),
                const SizedBox(height: 12),
                TextField(controller: ssid, autofocus: true, autocorrect: false,
                    decoration: const InputDecoration(labelText: 'Network name')),
                const SizedBox(height: 8),
                TextField(controller: pass, obscureText: true, autocorrect: false, enableSuggestions: false,
                    decoration: const InputDecoration(labelText: 'Password', helperText: 'Empty for an open network')),
              ]),
              actions: [
                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
                TextButton(onPressed: () => Navigator.pop(d, true), child: const Text('Add')),
              ],
            ));
    final s = ssid.text.trim(), p = pass.text;
    ssid.dispose();
    pass.clear();
    pass.dispose();
    if (ok != true || s.isEmpty) return;
    await _cfg({'add_wifi': {'ssid': s, 'pass': p}}, done: '$s saved.');
  }

  Future<void> _forgetWifi(String ssid) async {
    final ok = await showDialog<bool>(
        context: context,
        builder: (d) => AlertDialog(
              title: Text('Forget $ssid?'),
              content: const Text('The hub no longer joins this network.'),
              actions: [
                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
                TextButton(
                    onPressed: () => Navigator.pop(d, true),
                    style: TextButton.styleFrom(foregroundColor: Theme.of(d).colorScheme.error),
                    child: const Text('Forget')),
              ],
            ));
    if (ok == true) await _cfg({'forget_ssid': ssid}, done: '$ssid forgotten.');
  }

  @override
  Widget build(BuildContext context) {
    final p = widget.profile;
    final editable = _local && !busy;
    return Scaffold(
      appBar: AppBar(title: const Text('Hub settings')),
      body: ListenableBuilder(
        listenable: Listenable.merge([c, store]),
        builder: (context, _) => ListView(padding: const EdgeInsets.only(bottom: 32), children: [
          if (!_local)
            const Padding(padding: EdgeInsets.fromLTRB(16, 8, 16, 0), child: LocalOnlyNotice()),
          if (msg != null) Padding(padding: const EdgeInsets.fromLTRB(20, 12, 20, 0), child: Hint(msg!)),
          const SectionLabel('Connection'),
          Group([
            ListTile(
              title: const Text('Internet access'),
              trailing: Text(tunnelLabel(p.remote), style: TextStyle(color: mutedColor(context))),
              onTap: () => Navigator.push(context, MaterialPageRoute(
                  builder: (_) => TunnelScreen(profile: p, conn: c, onInvite: widget.onInvite))),
            ),
          ]),
          const SectionLabel('Wi-Fi networks'),
          Group([
            if (wifi == null)
              ListTile(
                title: Text(_local ? (busy ? 'Loading…' : 'Update your hub firmware to manage networks.')
                    : 'Shown when you are on the same Wi-Fi as your hub.'),
                enabled: false,
              )
            else ...[
              for (final n in wifi!)
                ListTile(
                  leading: Icon(n == wifiCur ? Icons.wifi_rounded : Icons.wifi_off_rounded,
                      color: n == wifiCur ? onlineColor(context) : mutedColor(context)),
                  title: Text(n),
                  subtitle: n == wifiCur ? const Text('Connected') : null,
                  trailing: n == wifiCur
                      ? null
                      : IconButton(
                          tooltip: 'Forget',
                          icon: const Icon(Icons.delete_outline_rounded),
                          onPressed: editable ? () => _forgetWifi(n) : null),
                ),
              ListTile(
                leading: const Icon(Icons.add_rounded),
                title: const Text('Add network'),
                subtitle: wifi!.length >= wifiMax ? Text('Up to $wifiMax networks. Forget one first.') : null,
                enabled: editable && wifi!.length < wifiMax,
                onTap: _addWifi,
              ),
            ],
          ]),
          const Padding(
            padding: EdgeInsets.fromLTRB(20, 8, 20, 0),
            child: Hint('The hub remembers up to 3 networks and joins the strongest one in range, '
                'so you can take it from home to another place.'),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 4, 12, 0),
            child: TextButton(
              onPressed: () => Navigator.push(context,
                  MaterialPageRoute(builder: (_) => ChangeWifiScreen(profile: p, conn: c))),
              child: const Text('Hub has no network? Set it up over Bluetooth'),
            ),
          ),
          const SectionLabel('Group'),
          Group([
            SwitchListTile(
              title: const Text('Offline messages'),
              subtitle: const Text('Members can leave messages for someone who is away. The hub keeps them '
                  'encrypted, in memory only, for up to 24 hours.'),
              value: mbox ?? c.mailboxAllowed,
              onChanged: editable && mbox != null
                  ? (v) => _cfg({'mbox': v}, done: v ? 'Offline messages on.' : 'Offline messages off.')
                  : null,
            ),
            ListTile(
              title: const Text('Notifications'),
              subtitle: const Text('New messages, hub back online'),
              trailing: Text((c.ntfyUrl ?? p.ntfyUrl ?? '').isEmpty && p.msgPush == null ? 'Off' : 'On',
                  style: TextStyle(color: mutedColor(context))),
              onTap: () => Navigator.push(context,
                  MaterialPageRoute(builder: (_) => NotificationsScreen(profile: p, conn: c))),
            ),
          ]),
        ]),
      ),
    );
  }
}
