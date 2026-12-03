import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:pilotflame/prov/setup_job.dart';

void main() {
  test('polls device completion instead of repeating a mutating operation', () async {
    var starts = 0, polls = 0;
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) { starts++; return {'ok': true, 'job': 7}; }
      expect(req['job_poll'], 7);
      return ++polls < 3 ? {'ok': true, 'job': 7, 'state': 'running'}
          : {'ok': true, 'job': 7, 'state': 'done', 'result': {'ok': true, 't': 'sealed'}};
    }, pollInterval: Duration.zero);
    expect((await jobs.run({'finish_owner': {'pk': 'same'}}))['t'], 'sealed');
    expect(starts, 1); expect(polls, 3); expect(jobs.hasPendingJob, isFalse);
  });

  test('lost BLE poll resumes the same device job on retry', () async {
    var starts = 0, polls = 0;
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) { starts++; return {'ok': true, 'job': 9}; }
      if (++polls == 1) throw StateError('BLE disconnected');
      return {'ok': true, 'job': 9, 'state': 'done', 'result': {'ok': true}};
    });
    final request = {'finish_owner': {'pk': 'same', 'os': 'same-secret'}};
    await expectLater(jobs.run(request), throwsStateError);
    expect(jobs.hasPendingJob, isTrue);
    expect((await jobs.run(request))['ok'], isTrue);
    expect(starts, 1);
  });

  test('timeout keeps the job and rejects a different operation until resumed', () async {
    var starts = 0;
    var completed = false;
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) { starts++; return {'ok': true, 'job': 5}; }
      return {'ok': true, 'job': 5, 'state': completed ? 'done' : 'running', 'result': {'ok': true}};
    }, timeout: const Duration(milliseconds: 5), pollInterval: const Duration(milliseconds: 10));
    await expectLater(jobs.run({'remember': true}), throwsA(isA<TimeoutException>()));
    await expectLater(jobs.run({'setup_done': true}), throwsStateError);
    completed = true;
    expect((await jobs.run({'remember': true}))['ok'], isTrue);
    expect(starts, 1);
  });

  test('serializes multiple configuration requests', () async {
    final seen = <String>[];
    var id = 0;
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) { seen.add('start${++id}'); return {'ok': true, 'job': id}; }
      seen.add('poll$id');
      await Future<void>.delayed(const Duration(milliseconds: 1));
      return {'ok': true, 'job': id, 'state': 'done', 'result': {'ok': true}};
    });
    await Future.wait([jobs.run({'name': 'a'}), jobs.run({'name': 'b'})]);
    expect(seen, ['start1', 'poll1', 'start2', 'poll2']);
  });

  test('device reboot clears lost job and allows an explicit retry', () async {
    var restarted = true;
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) return {'ok': true, 'job': 1};
      if (restarted) return {'ok': false, 'e': 'job_lost'};
      return {'ok': true, 'job': 1, 'state': 'done', 'result': {'ok': true}};
    });
    await expectLater(jobs.run({'remember': true}), throwsStateError);
    expect(jobs.hasPendingJob, isFalse);
    restarted = false;
    expect((await jobs.run({'remember': true}))['ok'], isTrue);
  });

  test('does not accept another job ID as a completed owner operation', () async {
    final jobs = SetupJobClient((req) async => req['_async'] == true ? {'ok': true, 'job': 4}
        : {'ok': true, 'job': 99, 'state': 'done', 'result': {'ok': true}});
    await expectLater(jobs.run({'finish_owner': {}}), throwsStateError);
  });

  test('retains compatibility with synchronous firmware', () async {
    final jobs = SetupJobClient((req) async => {'ok': true, 'owner_ble': true});
    expect((await jobs.run({'remember': true}))['ok'], isTrue);
  });
  test('boot identity prevents accepting a reused job number after restart', () async {
    final jobs = SetupJobClient((req) async {
      if (req['_async'] == true) return {'ok': true, 'job': 1, 'boot': 'old-boot'};
      expect(req['job_boot'], 'old-boot');
      return {'ok': true, 'job': 1, 'boot': 'new-boot', 'state': 'done', 'result': {'ok': true}};
    });
    await expectLater(jobs.run({'finish_owner': {}}), throwsStateError);
    expect(jobs.hasPendingJob, isFalse);
  });

}
