// Part of #3 (R28-F42)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f42_sovereign_ha/f42_sovereign_ha_screen.dart';

void main() {
  test('exposes expected F42 routePath constant', () {
    expect(F42SovereignHaScreen.routePath, '/vipro-prod/f42-sovereign-ha');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F42SovereignHaScreen(initialState: F42ViewState.loading)));
    expect(find.byKey(const Key('f42_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F42SovereignHaScreen(initialState: F42ViewState.empty, initialPeers: []),
      ),
    );
    expect(find.byKey(const Key('f42_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F42SovereignHaScreen(initialState: F42ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f42_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f42_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('hs-eu-fra-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE42_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F42SovereignHaScreen(initialState: F42ViewState.degraded)));
    expect(find.byKey(const Key('f42_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF42ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and triggers leader step-down election', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F42SovereignHaScreen(initialState: F42ViewState.ready)));
    expect(find.byKey(const Key('f42_quorum_summary')), findsOneWidget);
    expect(find.text('Term 42'), findsOneWidget);
    expect(find.text('hs-eu-fra-01'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f42_step_down_button')));
    await tester.pumpAndSettle();

    expect(find.text('Term 43'), findsOneWidget);
    expect(find.textContaining('Leader election completed for Term 43'), findsOneWidget);
  });
}
