// Part of #3 (R28-F80)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f80_autonomous_nl_engine/f80_autonomous_nl_engine_screen.dart';

void main() {
  test('exposes expected F80 routePath constant', () {
    expect(F80AutonomousNlEngineScreen.routePath, '/vipro-prod/f80-autonomous-nl-engine');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F80AutonomousNlEngineScreen(initialState: F80ViewState.loading)));
    expect(find.byKey(const Key('f80_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F80AutonomousNlEngineScreen(initialState: F80ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f80_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F80AutonomousNlEngineScreen(initialState: F80ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f80_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f80_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Drain degraded exit node eu-west-2 (shadow)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE80_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F80AutonomousNlEngineScreen(initialState: F80ViewState.degraded)));
    expect(find.byKey(const Key('f80_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF80ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles mode and toggles approval policy', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F80AutonomousNlEngineScreen(initialState: F80ViewState.ready)));
    expect(find.byKey(const Key('f80_summary_card')), findsOneWidget);
    expect(find.text('Mode: shadow'), findsOneWidget);
    expect(find.text('Policy: human-in-loop'), findsOneWidget);
    expect(find.text('Audit Ledger: 14'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f80_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: supervised'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f80_approval_policy_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Policy: auto-guardrail'), findsOneWidget);
  });
}
