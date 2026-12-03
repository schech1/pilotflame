import 'package:flutter/material.dart';

import '../core/hub.dart';
import '../core/store.dart';
import 'server.dart';
import 'theme.dart';

class ChatScreen extends StatefulWidget {
  final HubConnection conn;
  final Member peer;
  final ServerProfile profile;
  const ChatScreen({super.key, required this.conn, required this.peer, required this.profile});
  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final ctl = TextEditingController();

  @override
  void initState() {
    super.initState();
    widget.conn.addListener(_connectionChanged);
    _markRead();
  }

  void _connectionChanged() {
    if (!widget.conn.canSend) ctl.clear();
    _markRead();
  }

  /// on screen = read (the app locks itself in the background)
  void _markRead() {
    if (!widget.conn.hasUnread(widget.peer.id)) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && (ModalRoute.of(context)?.isCurrent ?? false)) widget.conn.markRead(widget.peer.id);
    });
  }

  @override
  void dispose() {
    widget.conn.removeListener(_connectionChanged);
    ctl.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    final t = ctl.text.trim();
    if (t.isEmpty) return;
    try {
      await widget.conn.sendChat(widget.peer.id, t);
      ctl.clear();
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: ListenableBuilder(
          listenable: widget.conn,
          builder: (context, _) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Flexible(child: Text(widget.peer.name, overflow: TextOverflow.ellipsis)),
              const SizedBox(width: 6),
              Icon(Icons.verified_rounded, size: 18, color: okColor(context)),
            ]),
            Builder(builder: (context) {
              final on = widget.conn.roster.where((r) => r.id == widget.peer.id).firstOrNull?.online ?? false;
              return Row(children: [
                PresenceDot(on, size: 9),
                const SizedBox(width: 5),
                Text(!on ? (widget.conn.mailboxAllowed ? 'Offline · messages wait on the hub' : 'Offline') : widget.conn.isDirect(widget.peer.id) ? 'Online · Direct' : 'Online · Via hub',
                    style: TextStyle(fontSize: 12, color: on ? onlineColor(context) : mutedColor(context),
                        fontWeight: on ? FontWeight.w600 : FontWeight.w400)),
              ]);
            }),
          ]),
        ),
      ),
      body: ListenableBuilder(
        listenable: widget.conn,
        builder: (context, _) {
          final msgs = widget.conn.chats[widget.peer.id] ?? const [];
          final can = widget.conn.canTalkTo(widget.peer.id);
          return Column(children: [
            StatusBanner(widget.conn),
            Expanded(
              child: ListView.builder(
                reverse: true,
                padding: const EdgeInsets.all(12),
                itemCount: msgs.length,
                itemBuilder: (context, i) {
                  final idx = msgs.length - 1 - i;
                  final m = msgs[idx];
                  final newDay = idx == 0 || !_sameDay(msgs[idx - 1].at, m.at);
                  return Column(children: [
                    if (newDay) _DaySeparator(m.at),
                    _Bubble(m: m, peerName: widget.peer.name),
                  ]);
                },
              ),
            ),
            SafeArea(
              top: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(12, 6, 8, 10),
                child: Row(children: [
                  Expanded(
                    child: TextField(
                      controller: ctl,
                      enabled: can,
                      minLines: 1,
                      maxLines: 4,
                      enableSuggestions: false,
                      autocorrect: false,
                      enableIMEPersonalizedLearning: false,
                      decoration: InputDecoration(
                        hintText: can ? 'Message' : 'Waiting for hub…',
                        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                        border: OutlineInputBorder(borderRadius: BorderRadius.circular(24), borderSide: BorderSide.none),
                        enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(24), borderSide: BorderSide.none),
                        focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(24), borderSide: BorderSide.none),
                        fillColor: Theme.of(context).colorScheme.surfaceContainerHighest,
                      ),
                      onSubmitted: (_) => _send(),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filled(onPressed: can ? _send : null, icon: const Icon(Icons.arrow_upward_rounded)),
                ]),
              ),
            ),
          ]);
        },
      ),
    );
  }
}

bool _sameDay(DateTime a, DateTime b) => a.year == b.year && a.month == b.month && a.day == b.day;

String _two(int n) => n.toString().padLeft(2, '0');
String hhmm(DateTime t) => '${_two(t.hour)}:${_two(t.minute)}';

String dayLabel(DateTime t) {
  final now = DateTime.now();
  if (_sameDay(t, now)) return 'Today';
  if (_sameDay(t, now.subtract(const Duration(days: 1)))) return 'Yesterday';
  const wd = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const mo = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return '${wd[t.weekday - 1]}, ${t.day} ${mo[t.month - 1]}${t.year == now.year ? '' : ' ${t.year}'}';
}

class _DaySeparator extends StatelessWidget {
  final DateTime at;
  const _DaySeparator(this.at);
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: Center(
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
            decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.surfaceContainerHigh, borderRadius: BorderRadius.circular(10)),
            child: Text(dayLabel(at), style: TextStyle(fontSize: 12, color: mutedColor(context))),
          ),
        ),
      );
}

/// Message bubble: text, then send time and (own messages) delivery state.
class _Bubble extends StatelessWidget {
  final ChatMessage m;
  final String peerName;
  const _Bubble({required this.m, required this.peerName});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fg = m.mine ? cs.onPrimary : cs.onSurface;
    final meta = fg.withValues(alpha: 0.72);
    final (IconData? icon, Color tick, String state) = !m.mine
        ? (null, meta, '')
        : m.queued
            ? (Icons.schedule_rounded, meta, 'waiting for $peerName')
            : switch (m.state) {
                MsgState.sending => (Icons.schedule_rounded, meta, 'sending'),
                MsgState.sent => (Icons.done_rounded, meta, 'sent'),
                MsgState.delivered => (Icons.done_all_rounded, meta, 'delivered'),
                MsgState.read => (Icons.done_all_rounded,
                    Theme.of(context).brightness == Brightness.dark ? const Color(0xFF38BDF8) : const Color(0xFFBAE6FD), 'read'),
              };
    return Align(
      alignment: m.mine ? Alignment.centerRight : Alignment.centerLeft,
      child: Column(crossAxisAlignment: m.mine ? CrossAxisAlignment.end : CrossAxisAlignment.start, children: [
        Semantics(
          label: '${m.mine ? 'You' : peerName}, ${hhmm(m.at)}${state.isEmpty ? '' : ', $state'}',
          child: Container(
            margin: const EdgeInsets.symmetric(vertical: 2),
            padding: const EdgeInsets.fromLTRB(14, 8, 10, 6),
            constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.78),
            decoration: BoxDecoration(
              color: m.mine ? cs.primary : cs.surfaceContainerHighest,
              borderRadius: BorderRadius.only(
                topLeft: const Radius.circular(18),
                topRight: const Radius.circular(18),
                bottomLeft: Radius.circular(m.mine ? 18 : 5),
                bottomRight: Radius.circular(m.mine ? 5 : 18),
              ),
            ),
            // plain Text (not selectable): no copy of message contents to the clipboard
            child: Wrap(
              alignment: WrapAlignment.end,
              crossAxisAlignment: WrapCrossAlignment.end,
              spacing: 8,
              children: [
                Text(m.text, style: TextStyle(fontSize: 16, color: fg)),
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Row(mainAxisSize: MainAxisSize.min, children: [
                    Text(hhmm(m.at), style: TextStyle(fontSize: 11, color: meta)),
                    if (icon != null) ...[
                      const SizedBox(width: 3),
                      Icon(icon, size: 15, color: tick),
                    ],
                  ]),
                ),
              ],
            ),
          ),
        ),
        if (m.queued)
          Padding(
            padding: const EdgeInsets.only(bottom: 4, right: 4),
            child: Text('Waiting for $peerName · delivered when they come online',
                style: TextStyle(fontSize: 12, color: mutedColor(context))),
          ),
      ]),
    );
  }
}
