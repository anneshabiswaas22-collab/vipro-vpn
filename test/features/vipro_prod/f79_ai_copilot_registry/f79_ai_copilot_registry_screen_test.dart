// Part of #3 (R28-F79)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f79_ai_copilot_registry/f79_ai_copilot_registry_screen.dart';

void main() {
  test('exposes expected F79 routePath constant', () {
    expect(F79AiCopilotRegistryScreen.routePath, '/vipro-prod/f79-ai-copilot-registry');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F79AiCopilotRegistryScreen(initialState: F79ViewState.loading)));
    expect(find.byKey(const Key('f79_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F79AiCopilotRegistryScreen(initialState: F79ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f79_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F79AiCopilotRegistryScreen(initialState: F79ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f79_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f79_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('vipro-policy-8b (Apache-2.0)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE79_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F79AiCopilotRegistryScreen(initialState: F79ViewState.degraded)));
    expect(find.byKey(const Key('f79_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF79ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles quantization and toggles weight policy', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F79AiCopilotRegistryScreen(initialState: F79ViewState.ready)));
    expect(find.byKey(const Key('f79_summary_card')), findsOneWidget);
    expect(find.text('License: Apache-2.0'), findsOneWidget);
    expect(find.text('Quant: Q4_K_M'), findsOneWidget);
    expect(find.text('Context: 128k'), findsOneWidget);
    expect(find.text('Open-Weight Only'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f79_cycle_quant_button')));
    await tester.pumpAndSettle();
    expect(find.text('Quant: Q8_0'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f79_open_weight_switch')));
    await tester.pumpAndSettle();
    expect(find.text('All Weights'), findsOneWidget);
  });
}
