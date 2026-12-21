// Part of #3 (R28-F71)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f71_multiwan_failover/f71_multiwan_failover_screen.dart';

void main() {
  test('exposes expected F71 routePath constant', () {
    expect(F71MultiwanFailoverScreen.routePath, '/vipro-prod/f71-multiwan-failover');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F71MultiwanFailoverScreen(initialState: F71ViewState.loading)));
    expect(find.byKey(const Key('f71_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F71MultiwanFailoverScreen(initialState: F71ViewState.empty, initialLinks: []),
      ),
    );
    expect(find.byKey(const Key('f71_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F71MultiwanFailoverScreen(initialState: F71ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f71_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f71_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Wi-Fi 6 (wlan0)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE71_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F71MultiwanFailoverScreen(initialState: F71ViewState.degraded)));
    expect(find.byKey(const Key('f71_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF71ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and adjusts threshold and toggles auto-failback', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F71MultiwanFailoverScreen(initialState: F71ViewState.ready)));
    expect(find.byKey(const Key('f71_summary_card')), findsOneWidget);
    expect(find.text('Threshold: 150 ms'), findsOneWidget);
    expect(find.text('Auto-Failback On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f71_threshold_button')));
    await tester.pumpAndSettle();
    expect(find.text('Threshold: 200 ms'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f71_failback_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Auto-Failback Off'), findsOneWidget);
  });
}
