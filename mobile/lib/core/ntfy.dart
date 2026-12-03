import 'dart:convert';
import 'hub.dart';

/// Matches the firmware's HTTPS-only topic endpoint and bounded token fields.
class NtfySettings {
  final bool enabled;
  final String url;
  final String? token; // null = preserve, empty = remove
  const NtfySettings({required this.enabled, required this.url, this.token});

  /// Random, unguessable topic; "gh-" prefix: a self-hosted Pilotflame ntfy only allows these.
  static String newTopicUrl([String base = 'https://ntfy.sh']) =>
      '$base/gh-${randomBytes(16).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';

  /// "https://ntfy.sh/gh-abc" -> ("https://ntfy.sh", "gh-abc"). The ntfy app
  /// asks for server and topic separately.
  static (String server, String topic) split(String url) {
    final i = url.lastIndexOf('/');
    if (i <= 'https://'.length) return (url, '');
    return (url.substring(0, i), url.substring(i + 1));
  }

  static String join(String server, String topic) {
    var s = server.trim();
    while (s.endsWith('/')) {
      s = s.substring(0, s.length - 1);
    }
    if (s.isNotEmpty && !s.contains('://')) s = 'https://$s';
    return '$s/${topic.trim()}';
  }

  String? validate() {
    if (token != null && (utf8.encode(token!).length >= 160 || !RegExp(r'^[!-~]*$').hasMatch(token!))) {
      return 'Token: up to 159 characters, no spaces or line breaks.';
    }
    if (!enabled && url.isEmpty) return null;
    final u = Uri.tryParse(url);
    if (utf8.encode(url).length >= 256 || u == null || u.scheme != 'https' || u.host.isEmpty ||
        u.userInfo.isNotEmpty || u.hasQuery || u.hasFragment ||
        !RegExp(r'^https://[a-zA-Z0-9.\-:\[\]]+/[a-zA-Z0-9_-]+$').hasMatch(url) ||
        {'app', 'docs', 'file', 'static', 'v1', 'v2', 'account', 'settings'}.contains(u.path.substring(1))) {
      return 'Enter an HTTPS server (e.g. https://ntfy.sh) and a topic of letters, digits, - and _.';
    }
    return null;
  }

  Map<String, dynamic> toJson() => {'enabled': enabled, 'url': url, if (token != null) 'token': token};
}
