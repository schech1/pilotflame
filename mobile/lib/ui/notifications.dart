import 'package:flutter/material.dart';

import '../core/hub.dart';
import '../core/keyguard.dart';
import '../core/ntfy.dart';
import '../core/store.dart';
import '../main.dart';
import 'theme.dart';

class NotificationsScreen extends StatefulWidget {
  final ServerProfile profile;
  final HubConnection? conn;
  const NotificationsScreen({super.key, required this.profile, this.conn});
  @override
  State<NotificationsScreen> createState() => _NotificationsScreenState();
}

class _NotificationsScreenState extends State<NotificationsScreen> {
  final server = TextEditingController(), topic = TextEditingController(), token = TextEditingController();
  bool enabled = false, tokenSet = false, removeToken = false, busy = false, loaded = false;
  bool msgBusy = false;
  String? message, msgMessage;
  String subscription = '';
  bool get owner => widget.conn?.role == 'owner' || widget.profile.role == 'owner';
  bool get local => widget.conn?.canSend == true && widget.conn!.transportKind == 'local';

  @override
  void initState() {
    super.initState();
    final current = widget.conn?.ntfyUrl ?? widget.profile.ntfyUrl ?? '';
    subscription = current;
    enabled = current.isNotEmpty;
    _setUrl(current.isEmpty ? (store.selfHost?.newNtfyTopicUrl() ?? NtfySettings.newTopicUrl()) : current);
    if (owner && local) _load();
  }

  void _setUrl(String u) {
    final (sv, tp) = NtfySettings.split(u);
    server.text = sv;
    topic.text = tp;
  }

  String get _url => NtfySettings.join(server.text, topic.text);

  @override
  void dispose() {
    server.dispose();
    topic.dispose();
    token.clear();
    token.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() => busy = true);
    try {
      final r = await widget.conn!.request({'t': 'cfg'}, {'cfg'});
      if (r['ok'] != true || r['ntfy'] is! Map) throw 'Update your hub firmware to use notifications.';
      final cfg = r['ntfy'] as Map;
      if (!mounted) return;
      setState(() {
        enabled = cfg['enabled'] == true;
        if ((cfg['url'] as String? ?? '').isNotEmpty) _setUrl(cfg['url']);
        tokenSet = cfg['token_set'] == true;
        subscription = enabled ? cfg['url'] as String : '';
        loaded = true;
      });
    } catch (e) {
      if (mounted) setState(() => message = errorText(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  /// Server for this phone's own topic: the hub's push server if the owner set
  /// one (a Pilotflame ntfy accepts gh- topics without a login), else the own
  /// server, else ntfy.sh.
  String _newMsgTopic() {
    final hubNtfy = widget.conn?.ntfyUrl ?? widget.profile.ntfyUrl ?? '';
    if (hubNtfy.isNotEmpty) return NtfySettings.newTopicUrl(NtfySettings.split(hubNtfy).$1);
    return store.selfHost?.newNtfyTopicUrl() ?? NtfySettings.newTopicUrl();
  }

  Future<void> _setMsgPush(bool on) async {
    final p = widget.profile, c = widget.conn;
    setState(() { msgBusy = true; msgMessage = null; });
    try {
      p.msgPush = on ? (p.msgPush ?? _newMsgTopic()) : null;
      await store.save();
      if (c == null || !c.canSend) {
        msgMessage = on ? 'Saved. Your hub learns it the next time you connect.' : 'Off.';
        return;
      }
      final r = await c.syncPush();
      msgMessage = switch (r['t']) {
        'push_ok' => on ? 'On. Subscribe to the topic below in the ntfy app.' : 'Off. The hub forgot your topic.',
        _ when r['e'] == 'unknown' => 'Update your hub firmware to use this.',
        _ => 'The hub did not accept this.',
      };
    } catch (e) {
      msgMessage = errorText(e);
    } finally {
      if (mounted) setState(() => msgBusy = false);
    }
  }

  Future<void> _save() async {
    final cfg = NtfySettings(enabled: enabled, url: enabled || topic.text.trim().isNotEmpty ? _url : '',
        token: removeToken ? '' : token.text.isEmpty ? null : token.text);
    final error = cfg.validate();
    if (error != null) { setState(() => message = error); return; }
    setState(() { busy = true; message = null; });
    try {
      if (!owner || !local || !loaded) throw 'Connect on the same Wi-Fi as your hub to change this.';
      final r = await widget.conn!.request({'t': 'cfg', 'ntfy': cfg.toJson()}, {'cfg'});
      if (r['ok'] != true) throw 'Hub could not save the settings.';
      widget.profile.ntfyUrl = enabled ? cfg.url : null;
      await store.save();
      if (!mounted) return;
      setState(() {
        token.clear();
        removeToken = false;
        tokenSet = (r['ntfy'] as Map)['token_set'] == true;
        subscription = enabled ? cfg.url : '';
        message = enabled ? 'Saved.' : 'Notifications off.';
      });
    } catch (e) {
      if (mounted) setState(() => message = errorText(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final editable = !busy && local && loaded;
    return Scaffold(
      appBar: AppBar(title: const Text('Notifications')),
      body: ListView(padding: const EdgeInsets.fromLTRB(20, 8, 20, 32), children: [
        Text('New messages', style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 6),
        const Hint('When someone leaves you a message while you are away, the hub sends a push '
            'that only says "New message". Never who sent it or what it says.'),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: const Text('Notify me about new messages'),
          value: widget.profile.msgPush != null,
          onChanged: msgBusy ? null : _setMsgPush,
        ),
        if (msgMessage != null) Padding(padding: const EdgeInsets.only(bottom: 8), child: Hint(msgMessage!)),
        if (widget.profile.msgPush != null) ...[
          if (widget.conn != null && widget.conn!.canSend && !widget.conn!.mailboxAllowed)
            const Padding(padding: EdgeInsets.only(bottom: 8),
                child: Hint('Works once the owner turns on Offline messages for this hub.')),
          const Hint('In the ntfy app, tap + and enter this topic. Choose "Use another server" and enter the server.'),
          const SizedBox(height: 8),
          Group([
            _CopyRow(label: 'Server', value: NtfySettings.split(widget.profile.msgPush!).$1),
            _CopyRow(label: 'Topic', value: NtfySettings.split(widget.profile.msgPush!).$2),
          ]),
        ],
        const SizedBox(height: 28),
        Text('Hub back online', style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 6),
        const Hint('Get a push via the ntfy app when your hub comes back online. '
            'The alert says only that the hub is online.'),
        const SizedBox(height: 16),
        if (owner) ...[
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Notify when back online'),
            value: enabled,
            onChanged: editable ? (v) => setState(() => enabled = v) : null,
          ),
          if (!local) const Padding(padding: EdgeInsets.only(bottom: 12),
              child: Hint('Connect on the same Wi-Fi as your hub to change this.')),
          TextField(controller: server, enabled: editable, autocorrect: false, enableSuggestions: false,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(labelText: 'Server', hintText: 'https://ntfy.sh')),
          const SizedBox(height: 12),
          TextField(controller: topic, enabled: editable, autocorrect: false, enableSuggestions: false,
              decoration: const InputDecoration(labelText: 'Topic',
                  helperText: 'Random and secret: anyone who knows it can read the alerts')),
          Theme(
            data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: const Text('Advanced'),
              children: [
                TextField(controller: token, enabled: editable && !removeToken,
                    obscureText: true, autocorrect: false, enableSuggestions: false,
                    decoration: InputDecoration(labelText: 'Access token (optional)',
                        helperText: tokenSet ? 'Saved. Leave empty to keep it.' : null)),
                if (tokenSet) CheckboxListTile(contentPadding: EdgeInsets.zero,
                    title: const Text('Remove saved token'), value: removeToken,
                    onChanged: editable ? (v) => setState(() => removeToken = v == true) : null),
              ],
            ),
          ),
          const SizedBox(height: 16),
          FilledButton(onPressed: editable ? _save : null,
              child: busy ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2)) : const Text('Save')),
          if (!loaded && !busy && local) TextButton(onPressed: _load, child: const Text('Reload')),
          const SizedBox(height: 8),
        ],
        if (message != null) Padding(padding: const EdgeInsets.only(bottom: 12), child: Hint(message!)),
        if (subscription.isNotEmpty) ...[
          const SizedBox(height: 16),
          Text('Subscribe on this phone', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 6),
          const Hint('In the ntfy app, tap + and enter this topic. Choose "Use another server" and enter the server.'),
          const SizedBox(height: 12),
          Group([
            _CopyRow(label: 'Server', value: NtfySettings.split(subscription).$1),
            _CopyRow(label: 'Topic', value: NtfySettings.split(subscription).$2),
          ]),
        ] else if (!owner) const Hint("The owner hasn't turned on notifications."),
      ]),
    );
  }
}

class _CopyRow extends StatelessWidget {
  final String label, value;
  const _CopyRow({required this.label, required this.value});
  @override
  Widget build(BuildContext context) => ListTile(
        title: Text(label, style: TextStyle(fontSize: 13, color: mutedColor(context))),
        subtitle: SelectableText(value, style: const TextStyle(fontSize: 15)),
        trailing: IconButton(
          tooltip: 'Copy $label',
          icon: const Icon(Icons.copy_rounded, size: 20),
          onPressed: () => AppLock.copyEphemeral(value, seconds: 120),
        ),
      );
}
