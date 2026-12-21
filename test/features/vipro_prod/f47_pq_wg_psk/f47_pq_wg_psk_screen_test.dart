// Part of #3 (R28-F47)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f47_pq_wg_psk/f47_pq_wg_psk_screen.dart';

void main() {
  test('exposes expected F47 routePath constant', () {
    expect(F47PqWgPskScreen.routePath, '/vipro-prod/f47-pq-wg-psk');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F47PqWgPskScreen(initialState: F47ViewState.loading)));
    expect(find.byKey(const Key('f47_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F47PqWgPskScreen(initialState: F47ViewState.empty, initialTunnels: []),
      ),
    );
    expect(find.byKey(const Key('f47_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F47PqWgPskScreen(initialState: F47ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f47_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f47_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('wg-eu-zrh-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE47_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F47PqWgPskScreen(initialState: F47ViewState.degraded)));
    expect(find.byKey(const Key('f47_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF47ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and rotates PSK epoch', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F47PqWgPskScreen(initialState: F47ViewState.ready)));
    expect(find.byKey(const Key('f47_summary_card')), findsOneWidget);
    expect(find.text('Epoch 128'), findsOneWidget);
    expect(find.text('wg-eu-zrh-01'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f47_rotate_button')));
    await tester.pumpAndSettle();

    expect(find.text('Epoch 129'), findsOneWidget);
    expect(find.textContaining('ML-KEM-768 PSK rotated to Epoch 129'), findsOneWidget);
  });
}
