import 'dart:async';

import 'package:flutter/material.dart';

import '../main.dart';
import '../core/hub.dart';
import '../core/store.dart';
import '../prov/ble_unlock.dart';
import 'join.dart';
import 'recovery.dart';
import 'selfhost.dart';
import 'server.dart';
import 'setup_wizard.dart';
import 'theme.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  Timer? _lockScan;

  @override
  void initState() {
    super.initState();
    appLock.pendingLink.addListener(_link);
    WidgetsBinding.instance.addPostFrameCallback((_) => _link());
    // a hub that is not reachable may just be waiting to be unlocked: look for
    // its Bluetooth "PF-LOCK" advertisement while the list is open
    _lockScan = Timer.periodic(const Duration(seconds: 15), (_) => _scanLocked());
    Future.delayed(const Duration(seconds: 3), _scanLocked);
  }

  void _scanLocked() {
    if (!mounted || (ModalRoute.of(context)?.isCurrent == false)) return;
    final anyOffline = store.servers.any((p) => !p.setupPending && store.live[p.inst]?.status != HubStatus.online);
    if (anyOffline) LockedHubs.instance.refresh();
  }

  @override
  void dispose() {
    _lockScan?.cancel();
    appLock.pendingLink.removeListener(_link);
    super.dispose();
  }

  void _link() {
    final l = appLock.pendingLink.value;
    if (l == null || !l.startsWith('pilotflame://join') || !mounted) return;
    appLock.pendingLink.value = null;
    Navigator.push(context, MaterialPageRoute(builder: (_) => JoinScreen(scan: false, link: l)));
  }

  void _go(BuildContext sheet, Widget screen) {
    Navigator.pop(sheet);
    Navigator.push(context, MaterialPageRoute(builder: (_) => screen));
  }

  void _add() {
    showModalBottomSheet(
      context: context,
      showDragHandle: true,
      builder: (c) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(8, 0, 8, 12),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            ListTile(
              leading: const Icon(Icons.qr_code_scanner_rounded),
              title: const Text('Scan invite'),
              onTap: () => _go(c, const JoinScreen(scan: true)),
            ),
            ListTile(
              leading: const Icon(Icons.link_rounded),
              title: const Text('Paste invite link'),
              onTap: () => _go(c, const JoinScreen(scan: false)),
            ),
            ListTile(
              leading: const Icon(Icons.router_rounded),
              title: const Text('Set up a new hub'),
              onTap: () => _go(c, const SetupWizard()),
            ),
            ListTile(
              leading: const Icon(Icons.key_rounded),
              title: const Text('Restore with recovery key'),
              onTap: () => _go(c, const RecoveryRestoreScreen()),
            ),
          ]),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: store,
      builder: (context, _) => Scaffold(
        appBar: AppBar(
          title: const Text('Pilotflame'),
          actions: [
            IconButton(icon: const Icon(Icons.lock_outline_rounded), tooltip: 'Lock', onPressed: appLock.lock),
            IconButton(icon: const Icon(Icons.tune_rounded), tooltip: 'Settings',
                onPressed: () => Navigator.push(context, MaterialPageRoute(builder: (_) => const SettingsScreen()))),
          ],
        ),
        floatingActionButton: FloatingActionButton(
          onPressed: _add,
          tooltip: 'Add',
          child: const Icon(Icons.add_rounded),
        ),
        body: store.servers.isEmpty
            ? _Empty(onAdd: _add)
            : ListView(padding: const EdgeInsets.only(top: 8, bottom: 96), children: [
                for (final s in store.servers)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 0, 16, 10),
                    child: _ServerTile(key: ValueKey(s.inst), profile: s),
                  ),
              ]),
      ),
    );
  }
}

class _ServerTile extends StatefulWidget {
  final ServerProfile profile;
  const _ServerTile({super.key, required this.profile});
  @override
  State<_ServerTile> createState() => _ServerTileState();
}

class _ServerTileState extends State<_ServerTile> {
  Future<HubConnection>? _connection;
  @override
  void initState() { super.initState(); _start(); }
  @override
  void didUpdateWidget(covariant _ServerTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.profile, widget.profile)) _connection = null;
    _start();
  }
  void _start() {
    if (!widget.profile.setupPending) _connection ??= store.connection(widget.profile);
  }
  Widget _tile(BuildContext context, HubConnection? c) {
    final p = widget.profile;
    final online = c?.status == HubStatus.online;
    if (online) LockedHubs.instance.clear(p.shortId);
    final locked = !online && !p.setupPending && LockedHubs.instance.isLocked(p.shortId);
    final canUnlock = p.ownerSecret != null && p.unlockPk != null;
    final (String label, Color color) = p.setupPending
        ? ('Finish setup', Theme.of(context).colorScheme.tertiary)
        : locked
            ? (canUnlock ? 'Locked · tap to unlock' : 'Locked · waiting for owner', lockedColor(context))
            : switch (c?.status) {
                HubStatus.online => ('Online', onlineColor(context)),
                HubStatus.connecting => ('Connecting…', mutedColor(context)),
                _ => ('Unreachable', mutedColor(context)),
              };
    final offline = locked || p.setupPending ? null : store.offlineFor(p);
    final longGone = store.suggestVanish(offline);
    final (String shownLabel, Color shownColor) = longGone
        ? ('Offline since ${sinceText(DateTime.now().subtract(offline!))}', Theme.of(context).colorScheme.error)
        : (label, color);
    return Card(
      child: ListTile(
        contentPadding: const EdgeInsets.fromLTRB(16, 10, 12, 10),
        leading: CircleAvatar(
          radius: 22,
          backgroundColor: (locked ? lockedColor(context) : onlineColor(context)).withValues(alpha: online || locked ? 0.16 : 0.06),
          child: locked
              ? Icon(Icons.lock_rounded, color: lockedColor(context))
              : Text(p.name.isEmpty ? '?' : p.name[0].toUpperCase(),
                  style: TextStyle(fontWeight: FontWeight.w700, color: online ? onlineColor(context) : mutedColor(context))),
        ),
        title: Text(p.name, style: Theme.of(context).textTheme.titleMedium),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 4),
          child: Row(children: [
            locked
                ? Icon(Icons.lock_rounded, size: 14, color: color)
                : longGone
                    ? Icon(Icons.power_off_rounded, size: 14, color: shownColor)
                    : StatusDot(color, size: 10, hollow: !online && !p.setupPending),
            const SizedBox(width: 6),
            Flexible(
                child: Text(online ? '$label · ${c!.transportLabel}' : shownLabel,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(color: shownColor, fontWeight: online || locked || longGone ? FontWeight.w600 : null))),
          ]),
        ),
        trailing: p.role == 'owner' ? Text('Owner', style: TextStyle(fontSize: 12, color: mutedColor(context))) : null,
        onTap: () => Navigator.push(context, MaterialPageRoute(builder: (_) => ServerScreen(profile: p))),
      ),
    );
  }
  @override
  Widget build(BuildContext context) => FutureBuilder<HubConnection>(
    future: _connection,
    builder: (context, snap) => ListenableBuilder(
        listenable: snap.data == null ? LockedHubs.instance : Listenable.merge([snap.data!, LockedHubs.instance]),
        builder: (context, _) => _tile(context, snap.data)),
  );
}

class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key});

  Future<void> _erase(BuildContext context) async {
    final ok = await showDialog<bool>(
        context: context,
        builder: (d) => AlertDialog(
              title: const Text('Erase all data?'),
              content: const Text("Removes all hubs and keys from this phone. Hubs you own can only be unlocked "
                  'again with their recovery key.'),
              actions: [
                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
                TextButton(
                    onPressed: () => Navigator.pop(d, true),
                    style: TextButton.styleFrom(foregroundColor: Theme.of(d).colorScheme.error),
                    child: const Text('Erase')),
              ],
            ));
    if (ok == true) await appLock.wipeAll();
  }

  static String vanishLabel(int min) => min <= 0
      ? 'Never'
      : min % 1440 == 0
          ? '${min ~/ 1440} d'
          : min % 60 == 0
              ? '${min ~/ 60} h'
              : '$min min';

  Future<void> _vanishAfter(BuildContext context) async {
    final ctl = TextEditingController(text: '${store.vanishAfterMinutes}');
    String? error;
    final v = await showDialog<int>(
        context: context,
        builder: (d) => StatefulBuilder(
              builder: (d, set) {
                void submit() {
                  final n = int.tryParse(ctl.text.trim());
                  if (n == null || n < 0 || n > Store.vanishAfterMax) {
                    set(() => error = 'Enter 0 to ${Store.vanishAfterMax} minutes');
                  } else {
                    Navigator.pop(d, n);
                  }
                }

                return AlertDialog(
                  title: const Text('Kill switch warning'),
                  content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
                    const Hint('After how many minutes without the hub should the app offer to vanish it? '
                        '0 = never.'),
                    const SizedBox(height: 12),
                    TextField(
                      controller: ctl,
                      autofocus: true,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(suffixText: 'min', errorText: error),
                      onSubmitted: (_) => submit(),
                    ),
                    const SizedBox(height: 8),
                    Wrap(spacing: 8, children: [
                      for (final m in const [5, 15, 60, 360, 1440])
                        ActionChip(label: Text(vanishLabel(m)), onPressed: () => Navigator.pop(d, m)),
                    ]),
                  ]),
                  actions: [
                    TextButton(onPressed: () => Navigator.pop(d), child: const Text('Cancel')),
                    TextButton(onPressed: submit, child: const Text('Save')),
                  ],
                );
              },
            ));
    ctl.dispose();
    if (v != null) await store.setVanishAfterMinutes(v);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListenableBuilder(
        listenable: Listenable.merge([appLock, store]),
        builder: (context, _) => ListView(children: [
          const SectionLabel('Chats'),
          Group([
            SwitchListTile(
              title: const Text('Keep chats when offline'),
              subtitle: const Text('Messages stay until the app locks'),
              value: store.keepChats,
              onChanged: (v) => store.setKeepChats(v),
            ),
            SwitchListTile(
              title: const Text('Read receipts'),
              subtitle: const Text('Let contacts see when you have read their messages. '
                  'Delivery receipts are always sent, end-to-end encrypted.'),
              value: store.readReceipts,
              onChanged: (v) => store.setReadReceipts(v),
            ),
            SwitchListTile(
              title: const Text('Direct connection'),
              subtitle: const Text('Send messages phone to phone when possible. Works only with contacts who '
                  'turned it on too. They see your IP address.'),
              value: store.directPath,
              onChanged: (v) => store.setDirectPath(v),
            ),
            ListTile(
              title: const Text('Kill switch warning'),
              subtitle: const Text('Offer to vanish a hub that has been offline this long'),
              trailing: Text(vanishLabel(store.vanishAfterMinutes), style: TextStyle(color: mutedColor(context))),
              onTap: () => _vanishAfter(context),
            ),
          ]),
          // only for people who run hubs: members never need their own server
          if (store.selfHost != null || store.servers.any((p) => p.role == 'owner')) ...[
          const SectionLabel('Server'),
          Group([
            ListTile(
              title: const Text('Self-hosted server'),
              trailing: Text(store.selfHost?.domain ?? 'Off', style: TextStyle(color: mutedColor(context))),
              onTap: () => Navigator.push(context, MaterialPageRoute(builder: (_) => const SelfHostScreen())),
            ),
          ]),
          ],
          const SectionLabel('Security'),
          Group([
            if (appLock.biometry != 'none')
              SwitchListTile(
                title: Text(appLock.biometry == 'touchID' ? 'Touch ID' : 'Face ID'),
                value: appLock.biometricEnabled,
                onChanged: (v) => appLock.setBiometric(v),
              ),
            ListTile(
              title: const Text('Key storage'),
              trailing: Text(appLock.hardware ? 'Secure Enclave' : 'Keychain',
                  style: TextStyle(color: mutedColor(context))),
            ),
          ]),
          const SizedBox(height: 24),
          Group([
            ListTile(
              title: Text('Erase all data', style: TextStyle(color: Theme.of(context).colorScheme.error)),
              onTap: () => _erase(context),
            ),
          ]),
          const SizedBox(height: 32),
        ]),
      ),
    );
  }
}

class _Empty extends StatelessWidget {
  final VoidCallback onAdd;
  const _Empty({required this.onAdd});
  @override
  Widget build(BuildContext context) => Center(
        child: Padding(
          padding: const EdgeInsets.all(32),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Container(
              width: 72, height: 72,
              decoration: BoxDecoration(color: okColor(context).withValues(alpha: 0.12), borderRadius: BorderRadius.circular(22)),
              child: Icon(Icons.forum_rounded, size: 34, color: okColor(context)),
            ),
            const SizedBox(height: 20),
            Text('No hubs yet', style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 6),
            const Hint('Set up your hub or join a group with an invite.', align: TextAlign.center),
            const SizedBox(height: 24),
            SizedBox(width: 200, child: FilledButton(onPressed: onAdd, child: const Text('Get started'))),
          ]),
        ),
      );
}
