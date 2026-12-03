import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../core/hub.dart';
import '../core/keyguard.dart';
import '../core/links.dart';
import '../core/store.dart';
import '../main.dart';
import '../prov/ble_unlock.dart';
import 'chat.dart';
import 'hub_settings.dart';
import 'notifications.dart';
import 'theme.dart';
import 'verify.dart';

/// The one way to drop a hub: asks, then removes [p] and everything belonging
/// to it from this phone. Returns true when the hub was vanished.
Future<bool> vanishHub(BuildContext context, ServerProfile p) async {
  final owner = p.ownerSecret != null;
  final ok = await showDialog<bool>(
      context: context,
      builder: (d) => AlertDialog(
            icon: Icon(Icons.warning_amber_rounded, color: Theme.of(d).colorScheme.error),
            title: Text('Vanish ${p.name}?'),
            content: Text([
              'This deletes the hub, its chats, your keys and every verified contact from this phone. '
                  'It cannot be undone.',
              if (owner)
                "This phone is the owner key. Without your recovery key nobody can ever unlock this hub again: "
                    'the group is gone for good.'
              else
                'If the hub comes back, you need a new invite to rejoin.',
            ].join('\n\n')),
            actions: [
              TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
              TextButton(
                  onPressed: () => Navigator.pop(d, true),
                  style: TextButton.styleFrom(foregroundColor: Theme.of(d).colorScheme.error),
                  child: const Text('Vanish')),
            ],
          ));
  if (ok != true) return false;
  await store.remove(p);
  LockedHubs.instance.clear(p.shortId);
  return true;
}

/// One-time invite. It always carries the hub's internet address, so new
/// members can connect from anywhere.
Future<void> showInviteSheet(BuildContext context, HubConnection c, ServerProfile p) async {
  final remote = p.remote;
  if (remote == null) return;
  final r = await c.request({'t': 'invite', 'ttl': 3600}, {'invite'});
  if (r['t'] != 'invite' || !context.mounted) return;
  final uri = Invite(addr: remote, transport: linkKind(remote), inst: unb64u(r['inst']),
          xPk: unb64u(r['x']), edPk: unb64u(r['ed']), tok: unb64u(r['tok']), name: p.name)
      .toUri();
  await showModalBottomSheet(
    context: context,
    isScrollControlled: true,
    showDragHandle: true,
    builder: (ctx) => SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Text('Invite to ${p.name}', style: Theme.of(ctx).textTheme.titleLarge),
          const SizedBox(height: 4),
          const Hint('Works once · expires in 1 hour'),
          const SizedBox(height: 20),
          QrBox(QrImageView(data: uri, size: 220)),
          const SizedBox(height: 16),
          FilledButton.icon(
            onPressed: () => AppLock.share(uri),
            icon: const Icon(Icons.ios_share_rounded),
            label: const Text('Share'),
          ),
          TextButton.icon(
            onPressed: () => AppLock.copyEphemeral(uri, seconds: 120),
            icon: const Icon(Icons.copy_rounded, size: 18),
            label: const Text('Copy link'),
          ),
        ]),
      ),
    ),
  );
}

/// Shown when the hub has been gone for a while: maybe the owner pulled the
/// plug on purpose (kill switch). Never shown for a hub seen waiting locked.
class VanishCard extends StatelessWidget {
  final ServerProfile profile;
  final Duration offline;
  final VoidCallback onVanished;
  const VanishCard({super.key, required this.profile, required this.offline, required this.onVanished});

  @override
  Widget build(BuildContext context) {
    final err = Theme.of(context).colorScheme.error;
    final since = sinceText(DateTime.now().subtract(offline));
    return Card(
      color: err.withValues(alpha: 0.08),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            Icon(Icons.power_off_rounded, color: err, size: 20),
            const SizedBox(width: 8),
            Expanded(child: Text('Hub is offline since $since',
                style: Theme.of(context).textTheme.titleMedium?.copyWith(color: err))),
          ]),
          const SizedBox(height: 6),
          const Hint('If the owner pulled the kill switch, this group is over. '
              'Do you want to vanish this hub and everything about it from this phone? '
              'Check your own connection first.'),
          const SizedBox(height: 14),
          OutlinedButton.icon(
            onPressed: () async {
              if (await vanishHub(context, profile)) onVanished();
            },
            style: OutlinedButton.styleFrom(foregroundColor: err, side: BorderSide(color: err.withValues(alpha: 0.5))),
            icon: const Icon(Icons.delete_forever_rounded, size: 20),
            label: const Text('Vanish this hub'),
          ),
        ]),
      ),
    );
  }
}

/// Thin bar shown only while the hub is not reachable.
class StatusBanner extends StatelessWidget {
  final HubConnection? c;
  const StatusBanner(this.c, {super.key});
  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final (String? text, Color color) = switch (c?.status) {
      HubStatus.online => (null, cs.primary),
      HubStatus.connecting => ('Connecting…', mutedColor(context)),
      _ => ('Hub unreachable', cs.error),
    };
    if (text == null) return const SizedBox.shrink();
    return Container(
      width: double.infinity,
      color: color.withValues(alpha: 0.12),
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      child: Row(children: [StatusDot(color), const SizedBox(width: 8), Text(text, style: TextStyle(color: color, fontWeight: FontWeight.w600))]),
    );
  }
}

class ServerScreen extends StatefulWidget {
  final ServerProfile profile;
  const ServerScreen({super.key, required this.profile});
  @override
  State<ServerScreen> createState() => _ServerScreenState();
}

class _ServerScreenState extends State<ServerScreen> {
  HubConnection? c;
  bool unlocking = false;
  String? unlockMsg;

  @override
  void initState() {
    super.initState();
    _connect();
  }

  Future<void> _connect() async {
    final conn = await store.connection(widget.profile);
    if (mounted) setState(() => c = conn);
  }

  /// Owner Unlock: the hub boots locked; only this phone can release it.
  Future<void> _unlockDevice() async {
    final p = widget.profile;
    setState(() {
      unlocking = true;
      unlockMsg = 'Looking for your hub…';
    });
    try {
      await BleUnlocker.unlock(
          shortId: p.shortId, inst: unb64u(p.inst), unlockPk: unb64u(p.unlockPk!),
          holder: await p.keyPair(), secret: unb64u(p.ownerSecret!));
      if (!mounted) return;
      setState(() => unlockMsg = 'Unlocked. Connecting…');
      await c?.reconnect();
      for (var i = 0; i < 20 && c?.status != HubStatus.online; i++) {
        await Future.delayed(const Duration(seconds: 1));
      }
      if (mounted) setState(() => unlockMsg = null);
    } catch (e) {
      if (mounted) setState(() => unlockMsg = errorText(e));
    } finally {
      if (mounted) setState(() => unlocking = false);
    }
  }

  Future<void> _invite() async {
    final remote = widget.profile.remote;
    if (remote == null) {
      await showDialog<void>(
          context: context,
          builder: (d) => AlertDialog(
                title: const Text('Set up internet access first'),
                content: const Text('Invites let people join from anywhere. Choose how your hub is reached in '
                    'Hub settings > Internet access.'),
                actions: [TextButton(onPressed: () => Navigator.pop(d), child: const Text('OK'))],
              ));
      return;
    }
    await showInviteSheet(context, c!, widget.profile);
  }

  Future<void> _revoke(Member m) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (d) => AlertDialog(
        title: Text('Remove ${m.name}?'),
        content: const Text('They lose access right away.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('Cancel')),
          TextButton(
              onPressed: () => Navigator.pop(d, true),
              style: TextButton.styleFrom(foregroundColor: Theme.of(d).colorScheme.error),
              child: const Text('Remove')),
        ],
      ),
    );
    if (ok == true) c!.send({'t': 'revoke', 'id': m.id});
  }

  void _diagnostics() {
    showModalBottomSheet(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (ctx) => ListenableBuilder(
        listenable: c!,
        builder: (ctx, _) => SafeArea(
          child: SizedBox(
            height: MediaQuery.of(ctx).size.height * 0.6,
            child: ListView(padding: const EdgeInsets.fromLTRB(20, 0, 20, 20), children: [
              Text('Diagnostics', style: Theme.of(ctx).textTheme.titleLarge),
              const SizedBox(height: 4),
              Hint('${c!.transportLabel}${c!.lastError.isEmpty ? '' : ' · ${c!.lastError}'}'),
              const SizedBox(height: 16),
              for (final l in c!.connLog.reversed.take(40))
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 2),
                  child: Text(l, style: const TextStyle(fontFamily: 'Menlo', fontSize: 11)),
                ),
            ]),
          ),
        ),
      ),
    );
  }

  void _checkKeyChanges() {
    final p = widget.profile;
    var changed = false;
    if (p.setupPending && c!.role == 'owner' && c!.status == HubStatus.online) {
      p.setupPending = false;
      changed = true;
    }
    if (c!.ntfyUrl != null && (p.ntfyUrl ?? '') != c!.ntfyUrl) {
      p.ntfyUrl = c!.ntfyUrl!.isEmpty ? null : c!.ntfyUrl;
      changed = true;
    }
    for (final m in c!.roster) {
      final known = p.knownKeys[m.name];
      if (known != null && known != m.id && p.verified.contains(known)) {
        // never accept a changed identity automatically
        p.verified.remove(known);
        changed = true;
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                duration: const Duration(seconds: 8),
                content: Text("${m.name}'s security key changed. Verify again before chatting.")));
          }
        });
      }
      if (p.knownKeys[m.name] != m.id) {
        p.knownKeys[m.name] = m.id;
        changed = true;
      }
    }
    if (changed) store.save();
  }

  Widget _header(BuildContext context) {
    final p = widget.profile;
    final online = c!.status == HubStatus.online;
    if (online) LockedHubs.instance.clear(p.shortId);
    final seenLocked = !online && LockedHubs.instance.isLocked(p.shortId);
    final (String label, Color color) = seenLocked
        ? ('Locked', lockedColor(context))
        : switch (c!.status) {
            HubStatus.online => ('Online', onlineColor(context)),
            HubStatus.connecting => ('Connecting…', mutedColor(context)),
            _ => ('Unreachable', Theme.of(context).colorScheme.error),
          };
    final locked = !online && p.ownerSecret != null && p.unlockPk != null;
    final offline = seenLocked ? null : store.offlineFor(p);
    final suggestVanish = store.suggestVanish(offline);
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 4, 20, 0),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          StatusPill(label, color),
          const SizedBox(width: 10),
          if (online) Text(c!.transportLabel, style: TextStyle(color: mutedColor(context))),
        ]),
        if (locked) ...[
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('Unlock your hub', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 4),
                Hint(unlockMsg ?? 'Your hub locks itself when it restarts. Keep this phone close.'),
                const SizedBox(height: 14),
                FilledButton(
                  onPressed: unlocking ? null : _unlockDevice,
                  child: unlocking
                      ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Text('Unlock'),
                ),
              ]),
            ),
          ),
        ] else if (!online && c!.lastError.isNotEmpty) ...[
          const SizedBox(height: 10),
          Hint(c!.lastError),
        ],
        if (suggestVanish) ...[
          const SizedBox(height: 16),
          VanishCard(profile: p, offline: offline!, onVanished: () {
            if (mounted) Navigator.pop(context);
          }),
        ],
      ]),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = widget.profile;
    return Scaffold(
      appBar: AppBar(
        title: Text(p.name),
        actions: [
          if (c != null)
            IconButton(
                tooltip: 'Your code',
                icon: const Icon(Icons.qr_code_rounded),
                onPressed: () => Navigator.push(context,
                    MaterialPageRoute(builder: (_) => MyCodeScreen(profile: p, conn: c!)))),
          if (c != null) ListenableBuilder(listenable: c!, builder: (context, _) => c!.role == 'owner'
              ? IconButton(onPressed: c!.canSend ? _invite : null, icon: const Icon(Icons.person_add_alt_rounded), tooltip: 'Invite')
              : const SizedBox.shrink()),
          PopupMenuButton(itemBuilder: (_) => [
            if (c != null && p.role == 'owner')
              PopupMenuItem(
                  onTap: () => Navigator.push(context, MaterialPageRoute(
                      builder: (_) => HubSettingsScreen(profile: p, conn: c!, onInvite: _invite))),
                  child: const Text('Hub settings'))
            else
              PopupMenuItem(
                  onTap: () => Navigator.push(context,
                      MaterialPageRoute(builder: (_) => NotificationsScreen(profile: p, conn: c))),
                  child: const Text('Notifications')),
            if (c != null) PopupMenuItem(onTap: _diagnostics, child: const Text('Diagnostics')),
            PopupMenuItem(
                onTap: () async {
                  if (await vanishHub(context, p) && context.mounted) Navigator.pop(context);
                },
                child: Text('Vanish from this phone', style: TextStyle(color: Theme.of(context).colorScheme.error))),
          ]),
        ],
      ),
      body: c == null
          ? const Center(child: CircularProgressIndicator())
          : ListenableBuilder(
              listenable: c!,
              builder: (context, _) {
                _checkKeyChanges();
                final others = c!.roster.where((m) => m.id != c!.myId).toList();
                return RefreshIndicator(
                  onRefresh: () async { await c?.reconnect(); },
                  child: ListView(padding: const EdgeInsets.only(bottom: 32), children: [
                    _header(context),
                    const SectionLabel('Members'),
                    if (others.isEmpty)
                      Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 20),
                        child: Hint(c!.status == HubStatus.online
                            ? (c!.role == 'owner' ? 'No one here yet. Use the invite button at the top to add someone.' : 'No one else here yet.')
                            : 'Members appear when the hub is online.'),
                      )
                    else
                      Group([
                        for (final m in others)
                          _MemberTile(
                            member: m,
                            verified: p.verified.contains(m.id),
                            direct: c!.isDirect(m.id),
                            unread: c!.hasUnread(m.id),
                            onTap: () => Navigator.push(
                                context,
                                MaterialPageRoute(
                                    builder: (_) => p.verified.contains(m.id)
                                        ? ChatScreen(conn: c!, peer: m, profile: p)
                                        : VerifyScreen(profile: p, me: c!.myId, peer: m, conn: c))),
                            onVerify: () => Navigator.push(context,
                                MaterialPageRoute(builder: (_) => VerifyScreen(profile: p, me: c!.myId, peer: m, conn: c))),
                            onRemove: c!.role == 'owner' && m.role != 'o' ? () => _revoke(m) : null,
                          ),
                      ]),
                  ]),
                );
              },
            ),
    );
  }
}

class _MemberTile extends StatelessWidget {
  final Member member;
  final bool verified, direct, unread;
  final VoidCallback onTap, onVerify;
  final VoidCallback? onRemove;
  const _MemberTile({required this.member, required this.verified, required this.direct, required this.unread,
      required this.onTap, required this.onVerify, this.onRemove});

  @override
  Widget build(BuildContext context) {
    final m = member;
    return ListTile(
      contentPadding: const EdgeInsets.fromLTRB(16, 6, 4, 6),
      leading: Stack(clipBehavior: Clip.none, children: [
        CircleAvatar(
          radius: 20,
          backgroundColor: Theme.of(context).colorScheme.surfaceContainerHighest,
          child: Text(m.name.isEmpty ? '?' : m.name[0].toUpperCase(), style: const TextStyle(fontWeight: FontWeight.w700)),
        ),
        Positioned(
          right: -1, bottom: -1,
          child: Container(
            padding: const EdgeInsets.all(2),
            decoration: BoxDecoration(color: Theme.of(context).colorScheme.surfaceContainer, shape: BoxShape.circle),
            child: PresenceDot(m.online, size: 12),
          ),
        ),
      ]),
      title: Text(m.name),
      subtitle: Text.rich(TextSpan(children: [
        TextSpan(
            text: m.online ? 'Online' : 'Offline',
            style: TextStyle(
                color: m.online ? onlineColor(context) : mutedColor(context),
                fontWeight: m.online ? FontWeight.w600 : FontWeight.w400)),
        TextSpan(
            text: !verified ? ' · Tap to verify' : m.online && direct ? ' · Direct · Verified' : ' · Verified',
            style: TextStyle(color: mutedColor(context))),
      ])),
      trailing: Row(mainAxisSize: MainAxisSize.min, children: [
        if (unread)
          Container(
            margin: const EdgeInsets.only(right: 4),
            padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
            decoration: BoxDecoration(color: okColor(context), borderRadius: BorderRadius.circular(10)),
            child: Text('New',
                style: TextStyle(color: Theme.of(context).colorScheme.onPrimary, fontSize: 11, fontWeight: FontWeight.w700)),
          ),
        PopupMenuButton(
          icon: Icon(verified ? Icons.verified_rounded : Icons.more_horiz_rounded,
              color: verified ? okColor(context) : mutedColor(context)),
          itemBuilder: (_) => [
            PopupMenuItem(onTap: onVerify, child: Text(verified ? 'Security code' : 'Verify')),
            if (onRemove != null) PopupMenuItem(onTap: onRemove, child: const Text('Remove from group')),
          ],
        ),
      ]),
      onTap: onTap,
    );
  }
}
