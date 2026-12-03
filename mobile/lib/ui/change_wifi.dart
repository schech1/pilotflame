// Owner: move the hub to another Wi-Fi over Bluetooth.
//   1. hold the hub's button for 3 s (physical presence) -> it opens setup
//      (a sealed hub restarts locked first; this phone unlocks it)
//   2. connect to the setup service (display code, or none on boards without one)
//   3. pick a network; the hub stores it in its vault and leaves setup
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_blue_plus/flutter_blue_plus.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../prov/ble_prov.dart';
import '../prov/ble_unlock.dart';
import 'theme.dart';

enum _S { find, code, wifi, joining, done }

class ChangeWifiScreen extends StatefulWidget {
  final ServerProfile profile;
  final HubConnection? conn;
  const ChangeWifiScreen({super.key, required this.profile, this.conn});
  @override
  State<ChangeWifiScreen> createState() => _ChangeWifiScreenState();
}

class _ChangeWifiScreenState extends State<ChangeWifiScreen> {
  final prov = BleProvisioner();
  final codeCtl = TextEditingController();
  _S step = _S.find;
  BluetoothDevice? dev;
  bool headless = false, busy = false, remember = true, _stop = false;
  String status = 'Hold the button on your hub for 3 seconds.';
  String? error;
  List<WifiNetwork> networks = [];

  String get _short => widget.profile.shortId;

  @override
  void initState() {
    super.initState();
    _find();
  }

  @override
  void dispose() {
    _stop = true;
    FlutterBluePlus.stopScan();
    prov.disconnect();
    codeCtl.dispose();
    super.dispose();
  }

  /// Waits for the hub to show up in setup mode; unlocks it first if it restarted locked.
  Future<void> _find() async {
    final p = widget.profile;
    final names = ['PROV_PF-$_short', 'PROV_PF-B-$_short', 'PF-LOCK-$_short'];
    final until = DateTime.now().add(const Duration(minutes: 3));
    try {
      await waitBluetoothOn();
      while (!_stop && DateTime.now().isBefore(until)) {
        String? seen;
        BluetoothDevice? found;
        final sub = FlutterBluePlus.scanResults.listen((rs) {
          for (final r in rs) {
            final n = r.advertisementData.advName.isNotEmpty ? r.advertisementData.advName : r.device.platformName;
            if (names.contains(n)) { seen = n; found = r.device; }
          }
        });
        await FlutterBluePlus.startScan(withNames: names, timeout: const Duration(seconds: 4));
        await Future<void>.delayed(const Duration(seconds: 4));
        await sub.cancel();
        await FlutterBluePlus.stopScan();
        if (_stop || !mounted) return;
        if (seen == 'PF-LOCK-$_short' && p.ownerSecret != null && p.unlockPk != null) {
          setState(() => status = 'Unlocking your hub…');
          await BleUnlocker.unlock(shortId: _short, inst: unb64u(p.inst), unlockPk: unb64u(p.unlockPk!),
              holder: await p.keyPair(), secret: unb64u(p.ownerSecret!));
          setState(() => status = 'Unlocked. Waiting for setup…');
          continue;
        }
        if (found != null && seen != null) {
          dev = found;
          headless = seen!.startsWith('PROV_PF-B-');
          setState(() => step = _S.code);
          if (headless) await _connect(BleProvisioner.headlessCode);
          return;
        }
      }
      if (mounted && !_stop) setState(() => error = "Hub not found. Hold its button for 3 seconds and try again.");
    } catch (e) {
      if (mounted) setState(() => error = errorText(e));
    }
  }

  Future<void> _connect(String code) async {
    setState(() { busy = true; error = null; status = 'Connecting…'; });
    try {
      await prov.connect(dev!, code);
      // make sure this is the hub we own before sending a Wi-Fi password
      final id = await prov.ghConfig({'setup_status': true});
      if (id['inst'] != widget.profile.inst) throw 'This is a different hub.';
      setState(() => status = 'Looking for Wi-Fi networks…');
      networks = await prov.scanWifi();
      setState(() => step = _S.wifi);
    } catch (e) {
      setState(() => error = errorText(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _join(String ssid, bool open) async {
    final pass = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(ssid),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          if (!open)
            TextField(controller: pass, obscureText: true, autofocus: true,
                decoration: const InputDecoration(hintText: 'Password')),
          StatefulBuilder(builder: (c, set) => SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Remember network'),
                value: remember,
                onChanged: (v) => set(() => remember = v),
              )),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(c, true), child: const Text('Join')),
        ],
      ),
    );
    if (ok != true) return;
    setState(() { step = _S.joining; busy = true; error = null; status = 'Joining $ssid…'; });
    try {
      await prov.setWifi(ssid, pass.text);
      pass.clear();
      final st = await prov.waitConnected();
      if (st.state != ProvState.connected) {
        throw st.state == ProvState.failedAuth ? 'Wrong Wi-Fi password.' : "Your hub couldn't join $ssid.";
      }
      await prov.ghConfig({'remember': remember, 'setup_done': true});
      await prov.disconnect();
      unawaited(widget.conn?.reconnect());
      setState(() { step = _S.done; status = 'Your hub is on $ssid.'; });
    } catch (e) {
      setState(() { step = _S.wifi; error = errorText(e); });
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Change Wi-Fi')),
      body: ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
        if (step != _S.wifi) ...[
          Text(status, style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 16),
        ],
        if (step == _S.find && error == null) ...[
          const Hint('Your hub stops its chats for a moment while you change the network.'),
          const SizedBox(height: 24),
          const Center(child: CircularProgressIndicator()),
        ],
        if (step == _S.code && !headless && !busy) ...[
          const Hint('Enter the code shown on your hub.'),
          const SizedBox(height: 12),
          TextField(controller: codeCtl, autocorrect: false, enableSuggestions: false, autofocus: true,
              style: const TextStyle(fontFamily: 'Menlo', fontSize: 20, letterSpacing: 2),
              decoration: const InputDecoration(hintText: 'Setup code')),
          const SizedBox(height: 16),
          FilledButton(onPressed: () => _connect(codeCtl.text.trim()), child: const Text('Connect')),
        ],
        if (step == _S.wifi)
          Card(child: Column(children: [
            for (final n in networks)
              ListTile(
                leading: Icon(n.open ? Icons.wifi_rounded : Icons.wifi_password_rounded),
                title: Text(n.ssid),
                trailing: n.rssi < -70 ? Text('Weak', style: TextStyle(color: mutedColor(context))) : null,
                onTap: busy ? null : () => _join(n.ssid, n.open),
              ),
          ])),
        if (busy && step != _S.find) const Padding(padding: EdgeInsets.all(24), child: Center(child: CircularProgressIndicator())),
        if (step == _S.done)
          FilledButton(onPressed: () => Navigator.pop(context), child: const Text('Done')),
        if (error != null) ...[
          ErrorLine(error!),
          const SizedBox(height: 12),
          if (step == _S.find)
            OutlinedButton(onPressed: () { setState(() => error = null); _find(); }, child: const Text('Try again')),
        ],
      ]),
    );
  }
}
