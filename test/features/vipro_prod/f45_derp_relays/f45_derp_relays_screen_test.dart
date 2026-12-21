// Part of #3 (R28-F45)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f45_derp_relays/f45_derp_relays_screen.dart';

void main() {
  test('exposes expected F45 routePath constant', () {
    expect(F45DerpRelaysScreen.routePath, '/vipro-prod/f45-derp-relays');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F45DerpRelaysScreen(initialState: F45ViewState.loading)));
    expect(find.byKey(const Key('f45_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F45DerpRelaysScreen(initialState: F45ViewState.empty, initialRelays: []),
      ),
    );
    expect(find.byKey(const Key('f45_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F45DerpRelaysScreen(initialState: F45ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f45_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f45_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.textContaining('eu-fra'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE45_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F45DerpRelaysScreen(initialState: F45ViewState.degraded)));
    expect(find.byKey(const Key('f45_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF45ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and applies PoW difficulty', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F45DerpRelaysScreen(initialState: F45ViewState.ready)));
    expect(find.byKey(const Key('f45_relay_summary')), findsOneWidget);
    expect(find.textContaining('eu-fra'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f45_apply_pow_button')));
    await tester.pumpAndSettle();

    expect(find.textContaining('Applied PoW difficulty 16 bits'), findsOneWidget);
  });
}
