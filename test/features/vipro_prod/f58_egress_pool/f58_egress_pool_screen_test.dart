// Part of #3 (R28-F58)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f58_egress_pool/f58_egress_pool_screen.dart';

void main() {
  test('exposes expected F58 routePath constant', () {
    expect(F58EgressPoolScreen.routePath, '/vipro-prod/f58-egress-pool');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F58EgressPoolScreen(initialState: F58ViewState.loading)));
    expect(find.byKey(const Key('f58_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F58EgressPoolScreen(initialState: F58ViewState.empty, initialLeases: []),
      ),
    );
    expect(find.byKey(const Key('f58_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F58EgressPoolScreen(initialState: F58ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f58_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f58_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('US - AS7922'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE58_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F58EgressPoolScreen(initialState: F58ViewState.degraded)));
    expect(find.byKey(const Key('f58_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF58ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and updates sticky TTL and session affinity', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F58EgressPoolScreen(initialState: F58ViewState.ready)));
    expect(find.byKey(const Key('f58_summary_card')), findsOneWidget);
    expect(find.text('Sticky TTL: 30m'), findsOneWidget);
    expect(find.text('US - AS7922'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f58_ttl_button')));
    await tester.pumpAndSettle();
    expect(find.text('Sticky TTL: 45m'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f58_sticky_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Rotating IP'), findsOneWidget);
  });
}
