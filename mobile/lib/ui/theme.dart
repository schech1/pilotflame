import 'package:flutter/material.dart';

const _accentDark = Color(0xFF3DD9A4);
const _accentLight = Color(0xFF0C8F66);

ThemeData buildTheme(Brightness b) {
  final dark = b == Brightness.dark;
  final accent = dark ? _accentDark : _accentLight;
  final bg = dark ? const Color(0xFF0D0E10) : const Color(0xFFF5F5F2);
  final surface = dark ? const Color(0xFF17191C) : Colors.white;
  final cs = ColorScheme.fromSeed(seedColor: accent, brightness: b).copyWith(
    primary: accent,
    onPrimary: dark ? const Color(0xFF00281A) : Colors.white,
    surface: bg,
    surfaceContainerLow: surface,
    surfaceContainer: surface,
    surfaceContainerHighest: dark ? const Color(0xFF23262A) : const Color(0xFFEBEBE7),
    outlineVariant: dark ? const Color(0xFF2A2D31) : const Color(0xFFE2E2DD),
    error: dark ? const Color(0xFFFF6B6B) : const Color(0xFFC62828),
  );
  final base = ThemeData(useMaterial3: true, colorScheme: cs, brightness: b);
  final text = base.textTheme.apply(
      bodyColor: dark ? const Color(0xFFECEDEE) : const Color(0xFF16181A),
      displayColor: dark ? const Color(0xFFECEDEE) : const Color(0xFF16181A));
  final shape = RoundedRectangleBorder(borderRadius: BorderRadius.circular(14));
  return base.copyWith(
    scaffoldBackgroundColor: bg,
    textTheme: text.copyWith(
      bodyLarge: text.bodyLarge?.copyWith(letterSpacing: 0),
      bodyMedium: text.bodyMedium?.copyWith(letterSpacing: 0),
      bodySmall: text.bodySmall?.copyWith(letterSpacing: 0),
      labelLarge: text.labelLarge?.copyWith(letterSpacing: 0),
      headlineMedium: text.headlineMedium?.copyWith(fontWeight: FontWeight.w700, letterSpacing: -0.5),
      headlineSmall: text.headlineSmall?.copyWith(fontWeight: FontWeight.w700, letterSpacing: -0.3),
      titleLarge: text.titleLarge?.copyWith(fontWeight: FontWeight.w600, letterSpacing: -0.2),
      titleMedium: text.titleMedium?.copyWith(fontWeight: FontWeight.w600),
    ),
    appBarTheme: AppBarTheme(
      backgroundColor: bg,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      scrolledUnderElevation: 0,
      centerTitle: false,
      titleTextStyle: text.titleLarge,
    ),
    cardTheme: CardThemeData(
      color: surface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16), side: BorderSide(color: cs.outlineVariant)),
    ),
    listTileTheme: ListTileThemeData(
      contentPadding: const EdgeInsets.symmetric(horizontal: 16),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      subtitleTextStyle: text.bodyMedium?.copyWith(color: dark ? const Color(0xFF9A9FA5) : const Color(0xFF6B7075)),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(minimumSize: const Size.fromHeight(52), shape: shape,
          textStyle: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(minimumSize: const Size.fromHeight(52), shape: shape,
          side: BorderSide(color: cs.outlineVariant),
          textStyle: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(shape: shape, textStyle: const TextStyle(fontWeight: FontWeight.w600)),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: surface,
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: cs.outlineVariant)),
      enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: cs.outlineVariant)),
      focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: accent, width: 1.5)),
    ),
    switchTheme: SwitchThemeData(
      thumbColor: WidgetStateProperty.resolveWith((s) => s.contains(WidgetState.selected) ? Colors.white : null),
      trackColor: WidgetStateProperty.resolveWith((s) => s.contains(WidgetState.selected) ? accent : null),
    ),
    dividerTheme: DividerThemeData(color: cs.outlineVariant, thickness: 1, space: 1),
    bottomSheetTheme: BottomSheetThemeData(backgroundColor: surface, surfaceTintColor: Colors.transparent),
    dialogTheme: DialogThemeData(backgroundColor: surface, surfaceTintColor: Colors.transparent),
    snackBarTheme: const SnackBarThemeData(behavior: SnackBarBehavior.floating),
  );
}

Color okColor(BuildContext c) => Theme.of(c).colorScheme.primary;
Color mutedColor(BuildContext c) =>
    Theme.of(c).brightness == Brightness.dark ? const Color(0xFF9A9FA5) : const Color(0xFF6B7075);

/// Readable error text: drop Dart prefixes like "Bad state:".
String errorText(Object e) {
  var s = '$e';
  for (final p in ['Bad state: ', 'Exception: ', 'FormatException: ', 'TimeoutException: ', 'StateError: ']) {
    if (s.startsWith(p)) s = s.substring(p.length);
  }
  if (s.startsWith('TimeoutException')) return 'Timed out. Try again.';
  if (s.contains('FlutterBluePlusException') && s.contains('Timed out')) return "Can't reach the hub over Bluetooth.";
  return s.trim();
}

const _months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/// "today 14:05", "yesterday 09:12", "2 Dec 14:05", "2 Dec 2025" (older years).
String sinceText(DateTime t, {DateTime? now}) {
  final n = now ?? DateTime.now();
  String two(int v) => v.toString().padLeft(2, '0');
  final time = '${two(t.hour)}:${two(t.minute)}';
  final day = DateTime(t.year, t.month, t.day);
  final today = DateTime(n.year, n.month, n.day);
  final days = today.difference(day).inDays;
  if (days <= 0) return 'today $time';
  if (days == 1) return 'yesterday $time';
  if (t.year != n.year) return '${t.day} ${_months[t.month - 1]} ${t.year}';
  return '${t.day} ${_months[t.month - 1]} $time';
}

/// Presence green: distinct from the brand/primary color used for "unread".
Color onlineColor(BuildContext c) =>
    Theme.of(c).brightness == Brightness.dark ? const Color(0xFF4ADE80) : const Color(0xFF16A34A);

/// Hub is running but waits for the owner phone over Bluetooth.
Color lockedColor(BuildContext c) =>
    Theme.of(c).brightness == Brightness.dark ? const Color(0xFFFBBF24) : const Color(0xFFD97706);

class StatusDot extends StatelessWidget {
  final Color color;
  final double size;
  /// ring instead of a filled dot (offline): readable without relying on color
  final bool hollow;
  const StatusDot(this.color, {super.key, this.size = 8, this.hollow = false});
  @override
  Widget build(BuildContext context) => Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
          color: hollow ? null : color,
          shape: BoxShape.circle,
          border: hollow ? Border.all(color: color, width: size >= 10 ? 2 : 1.5) : null));
}

/// Filled green = online, grey ring = offline.
class PresenceDot extends StatelessWidget {
  final bool online;
  final double size;
  const PresenceDot(this.online, {super.key, this.size = 10});
  @override
  Widget build(BuildContext context) => Semantics(
      label: online ? 'Online' : 'Offline',
      child: StatusDot(online ? onlineColor(context) : mutedColor(context), size: size, hollow: !online));
}

class StatusPill extends StatelessWidget {
  final String label;
  final Color color;
  const StatusPill(this.label, this.color, {super.key});
  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(color: color.withValues(alpha: 0.14), borderRadius: BorderRadius.circular(20)),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          StatusDot(color),
          const SizedBox(width: 6),
          Text(label, style: TextStyle(color: color, fontSize: 13, fontWeight: FontWeight.w600)),
        ]),
      );
}

class SectionLabel extends StatelessWidget {
  final String text;
  const SectionLabel(this.text, {super.key});
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.fromLTRB(20, 24, 20, 8),
        child: Text(text.toUpperCase(),
            style: TextStyle(fontSize: 12, letterSpacing: 0.8, fontWeight: FontWeight.w600, color: mutedColor(context))),
      );
}

class Hint extends StatelessWidget {
  final String text;
  final TextAlign align;
  const Hint(this.text, {super.key, this.align = TextAlign.start});
  @override
  Widget build(BuildContext context) =>
      Text(text, textAlign: align, style: TextStyle(fontSize: 13, color: mutedColor(context), height: 1.35));
}

class ErrorLine extends StatelessWidget {
  final String text;
  const ErrorLine(this.text, {super.key});
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(top: 12),
        child: Text(text, style: TextStyle(color: Theme.of(context).colorScheme.error)),
      );
}

/// Grouped list section on a card.
class Group extends StatelessWidget {
  final List<Widget> children;
  const Group(this.children, {super.key});
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16),
        child: Card(
          clipBehavior: Clip.antiAlias,
          child: Column(children: [
            for (var i = 0; i < children.length; i++) ...[
              if (i > 0) const Divider(indent: 16),
              children[i],
            ],
          ]),
        ),
      );
}

/// White box behind QR codes so they scan in dark mode.
class QrBox extends StatelessWidget {
  final Widget child;
  const QrBox(this.child, {super.key});
  @override
  Widget build(BuildContext context) => Center(
        child: Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(16)),
          child: child,
        ),
      );
}
