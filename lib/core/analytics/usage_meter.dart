import 'dart:async';
import 'dart:collection';

enum UsageOperation {
  start('core.start'),
  restart('core.restart'),
  importPreview('protocol.import');

  const UsageOperation(this.id);
  final String id;
}

enum UsageOutcome { ok, error, cancelled }

/// No URL, profile, exception or error text can be supplied to a measurement.
/// The desktop service owns durable storage, sampling and all remote exports.
final class UsageMeter {
  UsageMeter(this._send, {int Function()? elapsed, this.batchInterval = const Duration(seconds: 2)})
    : _elapsed = elapsed ?? _clock();

  static int Function() _clock() {
    final watch = Stopwatch()..start();
    return () => watch.elapsedMicroseconds;
  }

  final Future<void> Function(List<Map<String, String>>) _send;
  final Duration batchInterval;
  bool _draining = false;
  final int Function() _elapsed;
  final _pending = Queue<Map<String, String>>();
  bool _closed = false;
  int? _up;
  int? _down;
  int _bytes = 0;
  int _since = 0;

  void Function(UsageOutcome) begin(UsageOperation operation) {
    final start = _elapsed();
    return (outcome) {
      unawaited(
        _report({'operation': operation.id, 'outcome': outcome.name, 'duration_us': (_elapsed() - start).toString()}),
      );
    };
  }

  // Take the first sample after opt-in as a baseline. The core can reset
  // either counter on restart. Skip a negative delta when it does.
  void traffic(int up, int down) {
    if (_closed || up < 0 || down < 0) return;
    final now = _elapsed();
    if (_up == null) {
      _since = now;
    } else {
      if (up >= _up!) _bytes += up - _up!;
      if (down >= _down!) _bytes += down - _down!;
    }
    _up = up;
    _down = down;
    if (now - _since >= Duration.microsecondsPerMinute) {
      _flush();
      _since = now;
    }
  }

  void endTraffic() {
    _flush();
    _up = _down = null;
  }

  void _flush() {
    if (_bytes == 0) return;
    unawaited(_report({'operation': 'core.traffic', 'outcome': 'ok', 'bytes': _bytes.toString()}));
    _bytes = 0;
  }

  Future<void> _report(Map<String, String> fields) async {
    // Serialize submissions to the enrollment's single authorization gate.
    // Send the first event immediately, then coalesce bursts to avoid
    // repeating credential reads and TLS work for every event.
    if (_closed || _pending.length >= 1000) return;
    _pending.addLast(fields);
    if (_draining) return;
    _draining = true;
    while (_pending.isNotEmpty) {
      final batch = <Map<String, String>>[];
      while (batch.length < 32 && _pending.isNotEmpty) {
        batch.add(_pending.removeFirst());
      }
      try {
        await _send(batch);
      } catch (_) {
        // A missing enrollment service must never interrupt connection handling.
      }
      if (!_closed && batchInterval > Duration.zero) await Future<void>.delayed(batchInterval);
    }
    _draining = false;
  }

  void close() {
    _closed = true;
    _pending.clear();
    _bytes = 0;
  }
}
