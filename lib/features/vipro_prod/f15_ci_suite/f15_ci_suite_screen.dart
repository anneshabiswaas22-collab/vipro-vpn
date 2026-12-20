import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F15: Automated Contract, Load & Regression CI Suite.
/// Part of #2 (R28-F15), Refs #18.
void registerF15CiSuiteFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F15',
      slug: 'automated-contract-load-regression-ci-suite',
      title: 'Contract, Load & Regression CI Suite',
      endpoint: '/api/v2/vipro_vpn/automated-contract-load-regression-ci-suite',
      builder: (_) => const F15CiSuiteScreen(),
    ),
  );
}

class F15QualitySnapshotItem {
  const F15QualitySnapshotItem({
    required this.snapshotId,
    required this.suiteName,
    required this.status,
    required this.p95LatencyMs,
    required this.p99LatencyMs,
    required this.schemaDriftDetected,
    required this.idorMatrixPassed,
  });

  final String snapshotId;
  final String suiteName;
  final String status;
  final double p95LatencyMs;
  final double p99LatencyMs;
  final bool schemaDriftDetected;
  final bool idorMatrixPassed;

  factory F15QualitySnapshotItem.fromJson(Map<String, dynamic> json) {
    return F15QualitySnapshotItem(
      snapshotId: (json['snapshot_id'] ?? '') as String,
      suiteName: (json['suite_name'] ?? '') as String,
      status: (json['status'] ?? 'UNKNOWN') as String,
      p95LatencyMs: ((json['p95_latency_ms'] ?? 0) as num).toDouble(),
      p99LatencyMs: ((json['p99_latency_ms'] ?? 0) as num).toDouble(),
      schemaDriftDetected: (json['schema_drift_detected'] ?? false) as bool,
      idorMatrixPassed: (json['idor_matrix_passed'] ?? true) as bool,
    );
  }
}

class F15CiSuiteScreen extends StatefulWidget {
  const F15CiSuiteScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F15CiSuiteScreen> createState() => _F15CiSuiteScreenState();
}

class _F15CiSuiteScreenState extends State<F15CiSuiteScreen> {
  final TextEditingController _suiteNameController = TextEditingController(text: 'release-gate');

  bool _loading = false;
  String? _error;
  bool? _ledgerValid;
  List<F15QualitySnapshotItem> _snapshots = const <F15QualitySnapshotItem>[];

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _suiteNameController.dispose();
    super.dispose();
  }

  Future<void> _runSuite() async {
    final suiteName = _suiteNameController.text.trim();
    if (suiteName.isEmpty) {
      setState(() => _error = 'Suite name is required.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final snapId = 'snap-${DateTime.now().millisecondsSinceEpoch}';
      final created = await _client.postJson(
        '/api/v2/vipro_vpn/automated-contract-load-regression-ci-suite/snapshots',
        <String, dynamic>{
          'snapshot_id': snapId,
          'suite_name': suiteName,
          'baseline_schema': const <String, String>{'route': 'string', 'status': 'string'},
          'candidate_schema': const <String, String>{'route': 'string', 'status': 'string'},
          'idor_probes': const <Map<String, dynamic>>[
            <String, dynamic>{
              'route': '/api/v2/vipro_vpn/snapshots',
              'method': 'GET',
              'expected_status': 403,
              'actual_status': 403,
            },
          ],
          'latency_samples_ms': const <double>[11.2, 14.8, 19.5, 24.0],
          'sla_threshold_ms': 45.0,
        },
      );
      setState(() {
        _snapshots = <F15QualitySnapshotItem>[F15QualitySnapshotItem.fromJson(created), ..._snapshots];
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Suite run failed: $e';
      });
    }
  }

  Future<void> _verifyLedger() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await _client.getJson('/api/v2/vipro_vpn/automated-contract-load-regression-ci-suite/verify-ledger');
      setState(() {
        _ledgerValid = (res['valid'] ?? false) as bool;
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Ledger verification failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F15 Contract & Load CI Suite')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(_error!, style: const TextStyle(color: Colors.red)),
              ),
            if (_ledgerValid != null)
              Card(
                color: _ledgerValid! ? Colors.green.shade50 : Colors.red.shade50,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Text(
                    _ledgerValid!
                        ? 'Immutable HMAC-SHA256 quality ledger verified.'
                        : 'Ledger integrity mismatch detected!',
                  ),
                ),
              ),
            TextField(
              key: const Key('f15_suite_name_input'),
              controller: _suiteNameController,
              decoration: const InputDecoration(labelText: 'CI Suite Name'),
            ),
            const SizedBox(height: 8),
            Row(
              children: <Widget>[
                ElevatedButton(
                  key: const Key('f15_run_suite_button'),
                  onPressed: _loading ? null : _runSuite,
                  child: const Text('Run Quality Gate'),
                ),
                const SizedBox(width: 12),
                OutlinedButton(
                  key: const Key('f15_verify_ledger_button'),
                  onPressed: _loading ? null : _verifyLedger,
                  child: const Text('Verify Ledger'),
                ),
              ],
            ),
            const SizedBox(height: 16),
            if (_loading) const Center(child: CircularProgressIndicator()),
            if (!_loading && _snapshots.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 16),
                child: Text('No CI quality snapshots recorded yet.'),
              ),
            ..._snapshots.map(
              (s) => ListTile(
                title: Text('${s.suiteName} (${s.status})'),
                subtitle: Text(
                  'P95: ${s.p95LatencyMs.toStringAsFixed(1)}ms | P99: ${s.p99LatencyMs.toStringAsFixed(1)}ms | Drift: ${s.schemaDriftDetected ? 'YES' : 'NONE'} | IDOR: ${s.idorMatrixPassed ? 'PASS' : 'FAIL'}',
                ),
                trailing: Text(s.snapshotId),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
