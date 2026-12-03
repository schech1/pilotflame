// In-person identity verification: scan the partner's QR code (strongest) or
// compare the 60-digit safety number. Until verified, no communication.
//
// Your own code only holds the hub and your key, so you can show it any time
// (hub screen > QR icon); whoever scans it verifies you on their phone.
import 'package:cryptography/cryptography.dart' hide CipherState;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../core/hub.dart';
import '../core/store.dart';
import '../main.dart';
import 'chat.dart';
import 'theme.dart';

Future<String> safetyNumber(String inst, String a, String b) async {
  final keys = [a, b]..sort();
  final h = (await Sha256().hash([...unb64u(inst), ...unb64u(keys[0]), ...unb64u(keys[1])])).bytes;
  final buf = StringBuffer();
  for (var i = 0; i < 12; i++) {
    final v = ((h[i * 2] << 8) | h[i * 2 + 1]) % 100000;
    buf.write(v.toString().padLeft(5, '0'));
    if (i % 3 == 2 && i < 11) {
      buf.write('\n');
    } else if (i < 11) {
      buf.write(' ');
    }
  }
  return buf.toString();
}

const _prefix = 'pilotflame-verify:';

/// Your code for this hub: hub instance and your key, nothing about the scanner.
String myVerifyCode(String inst, String me) => '$_prefix$inst:$me';

/// (inst, key) from a scanned code, or null if it is not one.
(String, String)? parseVerifyCode(String v) {
  if (!v.startsWith(_prefix)) return null;
  final p = v.substring(_prefix.length).split(':');
  return p.length == 2 && p[0].isNotEmpty && p[1].isNotEmpty ? (p[0], p[1]) : null;
}

/// Marks [peer] verified on this phone and remembers its key under its name.
Future<void> markVerified(ServerProfile p, Member peer) async {
  p.verified.add(peer.id);
  p.knownKeys[peer.name] = peer.id;
  await store.save();
  HapticFeedback.heavyImpact();
}

/// Big success state: the partner is verified, chatting is possible now.
class _VerifiedCard extends StatelessWidget {
  final String name;
  final VoidCallback? onChat;
  const _VerifiedCard({required this.name, this.onChat});
  @override
  Widget build(BuildContext context) {
    final ok = onlineColor(context);
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0.6, end: 1),
      duration: const Duration(milliseconds: 450),
      curve: Curves.elasticOut,
      builder: (context, s, child) => Transform.scale(scale: s, child: child),
      child: Card(
        color: ok.withValues(alpha: 0.12),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(20, 24, 20, 20),
          child: Column(children: [
            Container(
              width: 72, height: 72,
              decoration: BoxDecoration(color: ok, shape: BoxShape.circle),
              child: const Icon(Icons.check_rounded, size: 46, color: Colors.white),
            ),
            const SizedBox(height: 14),
            Text('$name is verified', textAlign: TextAlign.center,
                style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700)),
            const SizedBox(height: 6),
            const Hint('You are talking to the right person. Messages are end-to-end encrypted.',
                align: TextAlign.center),
            if (onChat != null) ...[
              const SizedBox(height: 18),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                    onPressed: onChat, icon: const Icon(Icons.chat_bubble_rounded), label: const Text('Start chatting')),
              ),
            ],
          ]),
        ),
      ),
    );
  }
}

/// Your own code, large, so the other person can scan it.
class _MyCode extends StatelessWidget {
  final String inst, me;
  final String? hint;
  const _MyCode({required this.inst, required this.me, this.hint});
  @override
  Widget build(BuildContext context) => Column(children: [
        Text('Your code', style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 4),
        Hint(hint ?? 'Let the other person scan this with their phone.', align: TextAlign.center),
        const SizedBox(height: 14),
        QrBox(QrImageView(data: myVerifyCode(inst, me), size: 220)),
      ]);
}

class VerifyScreen extends StatefulWidget {
  final ServerProfile profile;
  final String me;
  final Member peer;
  /// To open the chat right after verifying; without it only the result shows.
  final HubConnection? conn;
  const VerifyScreen({super.key, required this.profile, required this.me, required this.peer, this.conn});
  @override
  State<VerifyScreen> createState() => _VerifyScreenState();
}

class _VerifyScreenState extends State<VerifyScreen> {
  String? number;
  bool scanning = false;
  String? error;

  bool get verified => widget.profile.verified.contains(widget.peer.id);

  @override
  void initState() {
    super.initState();
    safetyNumber(widget.profile.inst, widget.me, widget.peer.id).then((n) {
      if (mounted) setState(() => number = n);
    });
  }

  Future<void> _verified() async {
    await markVerified(widget.profile, widget.peer);
    if (mounted) setState(() => scanning = false);
  }

  Future<void> _unverify() async {
    widget.profile.verified.remove(widget.peer.id);
    await store.save();
    if (mounted) setState(() {});
  }

  void _onScan(String v) {
    final code = parseVerifyCode(v);
    if (code == null || !scanning) return;
    if (code.$1 == widget.profile.inst && code.$2 == widget.peer.id) {
      setState(() => scanning = false); // the camera keeps reporting the same code
      _verified();
    } else {
      setState(() {
        scanning = false;
        error = code.$1 == widget.profile.inst
            ? "This is someone else's code, not ${widget.peer.name}'s."
            : 'This code belongs to a different hub.';
      });
    }
  }

  Future<void> _compare() async {
    final ok = await showDialog<bool>(
        context: context,
        builder: (d) => AlertDialog(
              title: const Text('Do all numbers match?'),
              content: const Text('Only confirm if you compared every digit in person or on a call you trust.'),
              actions: [
                TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('No')),
                TextButton(onPressed: () => Navigator.pop(d, true), child: const Text('They match')),
              ],
            ));
    if (ok == true) await _verified();
  }

  void _chat() => Navigator.pushReplacement(context,
      MaterialPageRoute(builder: (_) => ChatScreen(conn: widget.conn!, peer: widget.peer, profile: widget.profile)));

  @override
  Widget build(BuildContext context) {
    final name = widget.peer.name;
    return Scaffold(
      appBar: AppBar(title: Text(verified ? name : 'Verify $name')),
      body: ListenableBuilder(
        listenable: store,
        builder: (context, _) => ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
          if (verified) ...[
            _VerifiedCard(name: name, onChat: widget.conn == null ? null : _chat),
            const SizedBox(height: 28),
            _MyCode(inst: widget.profile.inst, me: widget.me,
                hint: "If $name hasn't scanned you yet, show this so they can verify you too."),
            const SizedBox(height: 24),
            Center(
              child: TextButton(
                onPressed: _unverify,
                style: TextButton.styleFrom(foregroundColor: mutedColor(context)),
                child: const Text('Mark as not verified'),
              ),
            ),
          ] else ...[
            Hint('Meet $name in person. Scan their code, and let them scan yours.'),
            const SizedBox(height: 16),
            if (scanning)
              ClipRRect(
                borderRadius: BorderRadius.circular(16),
                child: SizedBox(
                  height: 280,
                  child: MobileScanner(onDetect: (cap) {
                    final v = cap.barcodes.firstOrNull?.rawValue;
                    if (v != null && scanning) _onScan(v);
                  }),
                ),
              ),
            if (error != null) ErrorLine(error!),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: () => setState(() {
                scanning = !scanning;
                error = null;
              }),
              icon: Icon(scanning ? Icons.close_rounded : Icons.qr_code_scanner_rounded),
              label: Text(scanning ? 'Cancel' : "Scan $name's code"),
            ),
            const SizedBox(height: 28),
            _MyCode(inst: widget.profile.inst, me: widget.me),
            const SizedBox(height: 16),
            Theme(
              data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
              child: ExpansionTile(
                tilePadding: EdgeInsets.zero,
                title: const Text('Not together? Compare numbers'),
                children: [
                  const Hint('Read the numbers to each other on a call you trust. All 60 digits must match.'),
                  const SizedBox(height: 12),
                  if (number != null)
                    Text(number!, textAlign: TextAlign.center,
                        style: const TextStyle(fontFamily: 'Menlo', fontSize: 19, letterSpacing: 1.5, height: 1.4)),
                  const SizedBox(height: 12),
                  OutlinedButton(onPressed: _compare, child: const Text('Numbers match')),
                ],
              ),
            ),
          ],
        ]),
      ),
    );
  }
}

/// Hub screen > QR icon: your code at any time, plus a scanner that verifies
/// whichever member's code you scan.
class MyCodeScreen extends StatefulWidget {
  final ServerProfile profile;
  final HubConnection conn;
  const MyCodeScreen({super.key, required this.profile, required this.conn});
  @override
  State<MyCodeScreen> createState() => _MyCodeScreenState();
}

class _MyCodeScreenState extends State<MyCodeScreen> {
  bool scanning = false;
  String? error;
  Member? justVerified;

  Future<void> _onScan(String v) async {
    final code = parseVerifyCode(v);
    if (code == null || !scanning) return;
    setState(() => scanning = false);
    if (code.$1 != widget.profile.inst) {
      setState(() => error = 'This code belongs to a different hub.');
      return;
    }
    final m = widget.conn.roster.where((r) => r.id == code.$2).firstOrNull;
    if (m == null) {
      setState(() => error = code.$2 == widget.conn.myId
          ? "That's your own code."
          : 'This person is not a member of this hub (or the hub is offline).');
      return;
    }
    await markVerified(widget.profile, m);
    if (mounted) {
      setState(() {
        justVerified = m;
        error = null;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final v = justVerified;
    return Scaffold(
      appBar: AppBar(title: const Text('Verify')),
      body: ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
        if (v != null) ...[
          _VerifiedCard(
            name: v.name,
            onChat: () => Navigator.pushReplacement(context, MaterialPageRoute(
                builder: (_) => ChatScreen(conn: widget.conn, peer: v, profile: widget.profile))),
          ),
          const SizedBox(height: 24),
        ],
        _MyCode(inst: widget.profile.inst, me: widget.conn.myId),
        const SizedBox(height: 24),
        if (scanning)
          ClipRRect(
            borderRadius: BorderRadius.circular(16),
            child: SizedBox(
              height: 280,
              child: MobileScanner(onDetect: (cap) {
                final raw = cap.barcodes.firstOrNull?.rawValue;
                if (raw != null) _onScan(raw);
              }),
            ),
          ),
        if (error != null) ErrorLine(error!),
        const SizedBox(height: 12),
        FilledButton.icon(
          onPressed: () => setState(() {
            scanning = !scanning;
            error = null;
          }),
          icon: Icon(scanning ? Icons.close_rounded : Icons.qr_code_scanner_rounded),
          label: Text(scanning ? 'Cancel' : "Scan someone's code"),
        ),
      ]),
    );
  }
}
