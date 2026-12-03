// Device setup via Bluetooth (Security 2): Wi-Fi, remember/temporary, relay,
// name, then claim and seal over the authenticated Bluetooth session.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../crypto/noise.dart';
import '../main.dart';
import '../prov/ble_prov.dart';
import 'recovery.dart';
import 'server.dart';
import 'theme.dart';
import '../core/links.dart';
import 'tunnel.dart';

enum _Step { scan, password, wifi, connecting, configure, claiming, done }

class SetupWizard extends StatefulWidget {
  const SetupWizard({super.key});
  @override
  State<SetupWizard> createState() => _SetupWizardState();
}

class _SetupWizardState extends State<SetupWizard> {
  _Step step = _Step.scan;
  final prov = BleProvisioner();
  List<FlameDevice> devices = [];
  FlameDevice? device;
  List<WifiNetwork> networks = [];
  StreamSubscription? _scanSub;
  String? error;
  bool busy = false, scanning = false;
  String progress = '';
  Timer? _stateTimer;
  bool _checkingState = false;
  int _scanGeneration = 0;
  bool remember = true;
  bool makeRecovery = true, automatic = false;
  String tunMode = defaultTunnelMode();
  final tunEpCtl = TextEditingController(text: defaultMqttEndpoints);
  String? ip;
  KeyPair25519? _ownerKey;
  Uint8List? _ownerSecret, _recoverySeed;
  Map<String, dynamic>? _configured;
  String? _claimCode;
  final pwCtl = TextEditingController();
  final nameCtl = TextEditingController();
  final ownerCtl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _scan();
    _stateTimer = Timer.periodic(const Duration(seconds: 3), (_) => _checkDeviceState());
  }

  @override
  void dispose() {
    _stateTimer?.cancel();
    _scanSub?.cancel();
    BleProvisioner.stopScan();
    prov.disconnect();
    _recoverySeed?.fillRange(0, _recoverySeed!.length, 0);
    _ownerSecret?.fillRange(0, _ownerSecret!.length, 0);
    for (final ctl in [pwCtl, nameCtl, ownerCtl, tunEpCtl]) { ctl.dispose(); }
    super.dispose();
  }

  void _scan() {
    final generation = ++_scanGeneration;
    _scanSub?.cancel();
    setState(() { devices = []; scanning = true; error = null; });
    _scanSub = BleProvisioner.scan().listen((d) {
      if (mounted && generation == _scanGeneration && step == _Step.scan) setState(() => devices = d);
    }, onError: (Object e) {
      if (mounted && generation == _scanGeneration) setState(() { error = errorText(e); scanning = false; });
    }, onDone: () { if (mounted && generation == _scanGeneration) setState(() => scanning = false); });
  }

  Future<void> _checkDeviceState() async {
    if (!mounted || busy || _checkingState ||
        prov.hasPendingJob || (step != _Step.configure && step != _Step.wifi)) {
      return;
    }
    _checkingState = true;
    try {
      if (!prov.isConnected) {
        // A dropped link or a discarded Security-2 session is not a reason to
        // send the user back: the password is still in RAM, rebuild quietly.
        if (!prov.hasCredentials) {
          setState(() { step = _Step.password; error = 'Bluetooth connection lost. Connect again.'; });
          return;
        }
        setState(() { busy = true; progress = 'Reconnecting…'; });
        try {
          await prov.ensureConnected();
        } finally {
          if (mounted) setState(() => busy = false);
        }
      }
      if (!mounted || step != _Step.configure) return;
      final st = await prov.status();
      if (!mounted || busy || step != _Step.configure) return;
      if (st.state != ProvState.connected) {
        setState(() { step = _Step.wifi; ip = null; error = 'Hub lost Wi-Fi. Pick a network again.'; });
      } else if (ip != st.ip) { setState(() => ip = st.ip); }
    } catch (e) {
      if (mounted && !busy) {
        setState(() { step = _Step.password; error = 'Connection lost. ${errorText(e)}'; });
      }
    } finally { _checkingState = false; }
  }

  /// Ask the ESP what it already has, so the wizard follows the device instead
  /// of assuming a fresh start (Wi-Fi may already be up after a reconnect).
  Future<void> _syncFromDevice() async {
    _phase('Checking hub…');
    final st = await prov.status();
    if (st.state == ProvState.connected) {
      ip = st.ip;
      if (mounted) setState(() => step = _Step.configure);
      return;
    }
    _phase('Looking for Wi-Fi networks…');
    networks = await prov.scanWifi();
    if (mounted) setState(() => step = _Step.wifi);
  }

  String _deviceError(Map result) => switch (result['e']) {
    'setup_timeout' => 'Hub did not confirm yet. Try again.',
    'setup_busy' || 'busy' => 'Hub is busy. Try again in a moment.',
    'claimed_or_denied' => 'This hub already has an owner.',
    'owner_not_ready' => 'Hub did not confirm yet. Try again.',
    'press_button' => 'The button on the hub was not pressed. Try again and press it once.',
    _ => 'Something went wrong. Try again.',
  };

  /// Boards without a display advertise PROV_PF-B-… and use a fixed code.
  static const headlessSetupCode = BleProvisioner.headlessCode;
  bool get _headless => device?.name.startsWith('PROV_PF-B-') ?? false;

  void _phase(String value) { if (mounted) setState(() => progress = value); }

  Future<void> _run(Future<void> Function() fn) async {
    if (busy) return;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await fn();
    } catch (e) {
      if (mounted) {
        setState(() {
          error = errorText(e);
          if (step == _Step.connecting) step = _Step.wifi;
          if (step == _Step.claiming && _configured == null) step = _Step.configure;
        });
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _connect() => _run(() async {
        _phase('Connecting…');
        await _scanSub?.cancel();
        await BleProvisioner.stopScan();
        if (pwCtl.text.trim().isEmpty && prov.hasCredentials) {
          await prov.ensureConnected();
        } else {
          await prov.connect(device!.dev, pwCtl.text.trim());
        }
        pwCtl.clear();
        if (_configured != null) {
          if (mounted) setState(() => step = _Step.claiming);
          return;
        }
        await _syncFromDevice();
      });

  Future<void> _chooseWifi(String ssid, bool open) async {
    final pass = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(ssid),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          if (!open)
            TextField(controller: pass, obscureText: true, autofocus: true,
                decoration: const InputDecoration(hintText: 'Password')),
          const SizedBox(height: 12),
          StatefulBuilder(
            builder: (c, set) => SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Remember network'),
              subtitle: Text(remember
                  ? 'Reconnects after a restart'
                  : 'Forgotten when the hub loses power'),
              value: remember,
              onChanged: (v) => set(() => remember = v),
            ),
          ),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(c, true), child: const Text('Join')),
        ],
      ),
    );
    if (ok != true) return;
    setState(() => step = _Step.connecting);
    await _run(() async {
      _phase('Sending Wi-Fi details…');
      await prov.setWifi(ssid, pass.text);
      pass.clear();
      _phase('Joining Wi-Fi…');
      final st = await prov.waitConnected();
      if (!mounted) return;
      if (st.state != ProvState.connected) {
        setState(() => step = _Step.wifi);
        final seen = networks.where((n) => n.ssid == ssid).firstOrNull;
        final weak = seen != null && seen.rssi < -70;
        final signal = seen == null || !weak ? '' : ' The signal at your hub is weak (${seen.rssi} dBm).';
        throw switch (st.state) {
          ProvState.failedAuth => 'Wrong Wi-Fi password.',
          ProvState.failedNotFound when seen != null =>
            "Your router didn't answer.$signal${weak ? ' Move the hub closer to the router.' : ' Try again.'}",
          ProvState.failedNotFound => 'Network not found. Only 2.4 GHz Wi-Fi is supported.',
          _ => "Couldn't join the network.$signal",
        };
      }
      ip = st.ip;
      setState(() => step = _Step.configure);
    });
  }

  Future<void> _configureAndClaim() => _run(() async {
        setState(() => step = _Step.claiming);
        final resuming = _configured != null;
        final eps = tunnelEndpoints(tunMode, tunEpCtl);
        final wire = tunnelWireMode(tunMode);
        if (_configured == null) {
          _phase('Checking Wi-Fi…');
          final wifi = await prov.status();
          if (wifi.state != ProvState.connected) {
            if (mounted) setState(() => step = _Step.wifi);
            throw 'Hub is not on Wi-Fi. Pick a network again.';
          }
          final req = <String, dynamic>{
            'remember': remember,
            if (nameCtl.text.trim().isNotEmpty) 'name': nameCtl.text.trim(),
            'tun': wire,
            'tun_ep': eps,
          };
          _phase('Saving settings…');
          var r = await prov.ghConfig(req);
          if (r['ok'] != true) throw _deviceError(r);
          if (r['owner_ble'] != true || r['unl'] == null) {
            throw 'Update your hub firmware to finish setup.';
          }
          if (!bytesEq(await instanceIdFor(unb64u(r['ed'])), unb64u(r['inst']))) {
            throw 'Hub identity is invalid';
          }
          _configured = r;
          _claimCode = r['claim'];
        }
        if (!mounted) return;
        setState(() => step = _Step.claiming);
        final r = _configured!;
        if (resuming && !prov.hasPendingJob) {
          _phase('Checking hub…');
          final actual = await prov.ghConfig({'setup_status': true});
          if (actual['ok'] != true) throw _deviceError(actual);
          if (actual['inst'] != r['inst'] || actual['x'] != r['x'] || actual['ed'] != r['ed']) {
            _configured = null;
            _ownerKey = null;
            _ownerSecret?.fillRange(0, _ownerSecret!.length, 0);
            _ownerSecret = null;
            _recoverySeed?.fillRange(0, _recoverySeed!.length, 0);
            _recoverySeed = null;
            throw 'This is a different hub now. Start setup again.';
          }
          _claimCode = actual['claim'] ?? _claimCode;
        }
        if (!prov.hasPendingJob) {
          final wifi = await prov.status();
          if (wifi.state != ProvState.connected) {
            if (mounted) setState(() => step = _Step.wifi);
            throw 'Hub lost Wi-Fi. Pick a network again.';
          }
          r['ip'] = wifi.ip;
        }
        // Keep the same phone identity and unlock secret across retries. Save them
        // before sealing, so a dropped final BLE reply cannot orphan the device.
        final existing = store.servers.where((p) => p.inst == r['inst']).firstOrNull;
        final kp = _ownerKey ??= existing == null ? await KeyPair25519.generate() : await existing.keyPair();
        if (!mounted) return;
        final addr = 'ws://${r['ip'] ?? ip}:${r['port'] ?? 8080}/v1/ws';
        final owner = <String, dynamic>{
          'pk': b64u(kp.pk), 'code': _claimCode, 'name': ownerCtl.text.trim().isEmpty ? 'Owner' : ownerCtl.text.trim(), 'automatic': automatic,
        };
        if (!automatic) {
          final os = _ownerSecret ??= existing?.ownerSecret == null ? randomBytes(32) : unb64u(existing!.ownerSecret!);
          owner['os'] = b64u(os);
          if (makeRecovery) {
            final seed = _recoverySeed ??= randomBytes(32);
            final rk = await RecoveryKey.derive(seed);
            owner['rs'] = b64u(rk.secret);
            owner['rpk'] = b64u(rk.keyPair.pk);
          }
        }
        final remote = '$wire:$eps';
        final p = ServerProfile(name: r['name'] ?? 'Pilotflame', addr: addr, transport: 'local',
            inst: r['inst'], x: r['x'], ed: r['ed'], sk: b64u(kp.sk), role: 'owner', setupPending: true, remote: remote,
            ownerSecret: automatic ? null : b64u(_ownerSecret!), unlockPk: automatic ? null : r['unl'],
            verified: existing?.verified, knownKeys: existing?.knownKeys);
        await store.add(p);
        if (!mounted || !appLock.isUnlocked) return;
        _phase('Securing your hub…');
        var result = await prov.ghConfig({'finish_owner': owner});
        // no display: the person at the hub confirms ownership with its button
        final waitUntil = DateTime.now().add(const Duration(minutes: 2));
        while (result['e'] == 'press_button' && DateTime.now().isBefore(waitUntil) && mounted) {
          _phase('Press the button on your hub');
          await Future<void>.delayed(const Duration(seconds: 2));
          result = await prov.ghConfig({'finish_owner': owner});
        }
        if (result['ok'] != true) throw _deviceError(result);
        _phase('Finishing…');
        p.setupPending = false;
        await store.save();
        // Stop the setup service only after the owner profile is safely stored.
        // A missing acknowledgement here is harmless: ownership is complete.
        try { await prov.ghConfig({'setup_done': true}); } catch (_) {}
        await prov.disconnect();
        if (!mounted) return;
        if (_recoverySeed != null) {
          await Navigator.push(context, MaterialPageRoute(
              builder: (_) => RecoverySheet(profile: p, seed: _recoverySeed!)));
          _recoverySeed?.fillRange(0, _recoverySeed!.length, 0);
          _recoverySeed = null;
          if (!mounted) return;
        }
        Navigator.of(context)
          ..pop()
          ..push(MaterialPageRoute(builder: (_) => ServerScreen(profile: p)));
      });

  @override
  Widget build(BuildContext context) {
    final (title, sub) = switch (step) {
      _Step.scan => ('Find your hub', 'Power it on. It shows Setup and a code.'),
      _Step.password => (device?.name ?? 'Hub', _headless ? 'Connecting to your hub…' : 'Enter the code shown on your hub.'),
      _Step.wifi => ('Choose Wi-Fi', '2.4 GHz only. For an iPhone hotspot, turn on Maximize Compatibility.'),
      _Step.connecting => ('Joining Wi-Fi', ''),
      _Step.configure => ('Almost done', ''),
      _Step.claiming => ('Securing your hub', 'Keep this phone close to the hub.'),
      _Step.done => ('Done', ''),
    };
    return Scaffold(
      appBar: AppBar(title: const Text('New hub')),
      body: SafeArea(
        child: ListView(padding: const EdgeInsets.fromLTRB(20, 4, 20, 32), children: [
          Text(title, style: Theme.of(context).textTheme.headlineSmall),
          if (sub.isNotEmpty) ...[const SizedBox(height: 6), Hint(sub)],
          const SizedBox(height: 20),
          if (error != null) Padding(padding: const EdgeInsets.only(bottom: 16), child: Card(
            color: Theme.of(context).colorScheme.error.withValues(alpha: 0.10),
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
            child: Padding(padding: const EdgeInsets.all(14),
                child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
          )),
          ..._body(),
          if (busy) Padding(padding: const EdgeInsets.only(top: 28), child: Column(children: [
            const SizedBox(width: 28, height: 28, child: CircularProgressIndicator(strokeWidth: 2.5)),
            const SizedBox(height: 12),
            Hint(progress, align: TextAlign.center),
          ])),
        ]),
      ),
    );
  }

  Widget _row({required IconData icon, required String title, String? trailing, VoidCallback? onTap}) => ListTile(
        leading: Icon(icon),
        title: Text(title),
        trailing: trailing == null ? const Icon(Icons.chevron_right_rounded)
            : Text(trailing, style: TextStyle(color: mutedColor(context), fontSize: 13)),
        onTap: onTap,
      );

  List<Widget> _body() {
    switch (step) {
      case _Step.scan:
        return [
          if (devices.isEmpty)
            Card(child: ListTile(
              leading: scanning
                  ? const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.bluetooth_disabled_rounded),
              title: Text(scanning ? 'Searching…' : 'No hub found'),
              subtitle: scanning ? null : const Text('Hold the button on your hub for 3 seconds to start setup.'),
            ))
          else
            Card(child: Column(children: [
              for (final d in devices)
                _row(icon: Icons.router_rounded, title: d.name,
                    trailing: d.rssi < -80 ? 'Weak signal' : null,
                    onTap: busy ? null : () {
                      setState(() { device = d; step = _Step.password; });
                      // boards without a display have no code: connect right away
                      if (_headless) {
                        pwCtl.text = headlessSetupCode;
                        _connect();
                      }
                    }),
            ])),
          const SizedBox(height: 12),
          TextButton.icon(onPressed: _scan, icon: const Icon(Icons.refresh_rounded), label: const Text('Search again')),
        ];
      case _Step.password:
        if (_headless) {
          return [if (!busy) FilledButton(onPressed: () { pwCtl.text = headlessSetupCode; _connect(); },
              child: const Text('Connect'))];
        }
        return [
          TextField(
            controller: pwCtl,
            autocorrect: false,
            enableSuggestions: false,
            autofocus: true,
            style: const TextStyle(fontFamily: 'Menlo', fontSize: 20, letterSpacing: 2),
            decoration: const InputDecoration(hintText: 'Setup code'),
            onSubmitted: busy ? null : (_) => _connect(),
          ),
          const SizedBox(height: 16),
          FilledButton(onPressed: busy ? null : _connect, child: const Text('Connect')),
        ];
      case _Step.wifi:
        return [
          Card(child: Column(children: [
            for (final n in networks)
              _row(
                icon: n.open ? Icons.wifi_rounded : Icons.wifi_password_rounded,
                title: n.ssid,
                trailing: n.rssi < -70 ? 'Weak' : null,
                onTap: busy ? null : () => _chooseWifi(n.ssid, n.open),
              ),
            _row(
              icon: Icons.edit_rounded,
              title: 'Other network…',
              onTap: busy ? null : () async {
                final c = TextEditingController();
                final ssid = await showDialog<String>(
                  context: context,
                  builder: (d) => AlertDialog(
                    title: const Text('Network name'),
                    content: TextField(controller: c, autofocus: true),
                    actions: [TextButton(onPressed: () => Navigator.pop(d, c.text), child: const Text('Next'))],
                  ),
                );
                if (ssid != null && ssid.isNotEmpty) _chooseWifi(ssid, false);
              },
            ),
          ])),
          const SizedBox(height: 12),
          TextButton.icon(
            onPressed: busy ? null : () => _run(() async {
              networks = await prov.scanWifi();
              setState(() {});
            }),
            icon: const Icon(Icons.refresh_rounded),
            label: const Text('Scan again'),
          ),
        ];
      case _Step.connecting:
        return const [];
      case _Step.configure:
        return [
          Card(child: ListTile(
            leading: Icon(Icons.check_circle_rounded, color: okColor(context)),
            title: const Text('Connected to Wi-Fi'),
            trailing: Text(ip ?? '', style: TextStyle(color: mutedColor(context))),
          )),
          const SizedBox(height: 16),
          TextField(controller: nameCtl, decoration: const InputDecoration(labelText: 'Hub name')),
          const SizedBox(height: 12),
          TextField(controller: ownerCtl, decoration: const InputDecoration(labelText: 'Your name')),
          const SectionLabel('Internet access'),
          TunnelPicker(mode: tunMode, endpoints: tunEpCtl, onMode: (m) => setState(() => tunMode = m)),
          const SizedBox(height: 8),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Create recovery key'),
            subtitle: const Text('Lets you take back the hub if you lose this phone'),
            value: makeRecovery && !automatic,
            onChanged: automatic ? null : (v) => setState(() => makeRecovery = v),
          ),
          ExpansionTile(
            tilePadding: EdgeInsets.zero,
            title: const Text('Advanced'),
            children: [
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Start without unlocking'),
                subtitle: const Text('Less secure. Anyone who takes the hub can start your group.'),
                value: automatic,
                onChanged: (v) async {
                  if (v) {
                    final ok = await showDialog<bool>(
                        context: context,
                        builder: (d) => AlertDialog(
                              title: const Text('Start without unlocking?'),
                              content: const Text('Your group data stays readable on the hub. If someone takes it, '
                                  'they can run your group without you.'),
                              actions: [
                                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
                                TextButton(onPressed: () => Navigator.pop(d, true), child: const Text('Turn on')),
                              ],
                            ));
                    if (ok != true) return;
                  }
                  setState(() => automatic = v);
                },
              ),
            ],
          ),
          const SizedBox(height: 16),
          FilledButton(onPressed: busy ? null : _configureAndClaim, child: const Text('Finish setup')),
        ];
      case _Step.claiming:
        return [
          if (!busy) FilledButton(onPressed: _configureAndClaim, child: const Text('Try again')),
          if (!busy && _configured != null && !prov.hasPendingJob)
            TextButton(onPressed: () {
              final saved = store.servers.where((p) => p.inst == _configured!['inst']).firstOrNull;
              if (saved != null) Navigator.push(context, MaterialPageRoute(builder: (_) => ServerScreen(profile: saved)));
            }, child: const Text('Open hub')),
        ];
      case _Step.done:
        return [];
    }
  }
}
