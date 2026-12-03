import 'dart:async';
import 'dart:convert';

/// One mutating device operation at a time. Keep a job ID across lost BLE polls
/// so retry reads the device outcome instead of sealing again.
class SetupJobClient {
  final Future<Map<String, dynamic>> Function(Map<String, dynamic>) exchange;
  final Duration pollInterval, timeout;
  int? _job;
  String? _request, _boot;
  Future<void> _tail = Future.value();
  SetupJobClient(this.exchange, {this.pollInterval = const Duration(milliseconds: 60),
      this.timeout = const Duration(seconds: 30)});

  bool get hasPendingJob => _job != null;

  Future<Map<String, dynamic>> run(Map<String, dynamic> request) {
    final result = Completer<Map<String, dynamic>>();
    _tail = _tail.then((_) async {
      try { result.complete(await _run(request)); }
      catch (e, st) { result.completeError(e, st); }
    });
    return result.future;
  }

  Future<Map<String, dynamic>> _run(Map<String, dynamic> request) async {
    final encoded = jsonEncode(request);
    if (_job != null && _request != encoded) {
      throw StateError('Still saving. Try again.');
    }
    if (_job == null) {
      final started = await exchange({...request, '_async': true});
      if (started['job'] == null) return started; // older firmware's synchronous response
      if (started['ok'] != true) throw StateError('Hub is busy. Try again.');
      _job = (started['job'] as num).toInt();
      _boot = started['boot'] as String?;
      _request = encoded;
    }
    final clock = Stopwatch()..start();
    while (clock.elapsed < timeout) {
      final response = await exchange({'job_poll': _job, if (_boot != null) 'job_boot': _boot});
      if (response['ok'] != true || (_boot != null && response['boot'] != _boot)) {
        _job = null; _request = null; _boot = null;
        throw StateError('Hub restarted. Start setup again.');
      }
      if (response['job'] != _job) throw StateError('Unexpected reply from hub. Try again.');
      if (response['state'] == 'done') {
        final result = Map<String, dynamic>.from(response['result'] as Map);
        _job = null; _request = null; _boot = null;
        return result;
      }
      await Future<void>.delayed(pollInterval);
    }
    throw TimeoutException('Hub is still saving. Try again.');
  }
}
