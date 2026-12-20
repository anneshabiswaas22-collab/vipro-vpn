import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f15_ci_suite/f15_ci_suite_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF15Client extends ViproProdClient {
  _FakeF15Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    return <String, dynamic>{
      'snapshot_id': body['snapshot_id'],
      'suite_name': body['suite_name'],
      'status': 'PASSED',
      'p95_latency_ms': 24.0,
      'p99_latency_ms': 24.0,
      'schema_drift_detected': false,
      'idor_matrix_passed': true,
    };
  }

  @override
  Future<Map<String, dynamic>> getJson(String path) async {
    return <String, dynamic>{'valid': true, 'checked_count': 1};
  }
}

void main() {
  testWidgets('F15 registers in ViproProdFeatureRegistry and runs quality gate + ledger check', (
    WidgetTester tester,
  ) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF15CiSuiteFeature();
    expect(ViproProdFeatureRegistry.findBySlug('automated-contract-load-regression-ci-suite'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F15CiSuiteScreen(client: _FakeF15Client())));
    expect(find.text('No CI quality snapshots recorded yet.'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f15_run_suite_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('release-gate (PASSED)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f15_verify_ledger_button')));
    await tester.pumpAndSettle();
    expect(find.text('Immutable HMAC-SHA256 quality ledger verified.'), findsOneWidget);
  });
}
