// Part of #3 (R28-F56)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f56_otlp_telemetry/f56_otlp_telemetry_screen.dart';

void main() {
  test('exposes expected F56 routePath constant', () {
    expect(F56OtlpTelemetryScreen.routePath, '/vipro-prod/f56-otlp-telemetry');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F56OtlpTelemetryScreen(initialState: F56ViewState.loading)));
    expect(find.byKey(const Key('f56_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F56OtlpTelemetryScreen(initialState: F56ViewState.empty, initialExporters: []),
      ),
    );
    expect(find.byKey(const Key('f56_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F56OtlpTelemetryScreen(initialState: F56ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f56_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f56_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('https://otlp.mesh.vipro.internal:4317'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE56_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F56OtlpTelemetryScreen(initialState: F56ViewState.degraded)));
    expect(find.byKey(const Key('f56_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF56ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and toggles zero-PII and active endpoint', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F56OtlpTelemetryScreen(initialState: F56ViewState.ready)));
    expect(find.byKey(const Key('f56_summary_card')), findsOneWidget);
    expect(find.text('Sampling: 10%'), findsOneWidget);
    expect(find.text('Zero-PII On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f56_zero_pii_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Zero-PII Off'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('f56_activate_exp-2')));
    await tester.tap(find.byKey(const Key('f56_activate_exp-2')));
    await tester.pumpAndSettle();
    expect(find.text('Sampling: 5%'), findsOneWidget);
  });
}
