// Part of #3 (R28-F62)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f62_zk_billing/f62_zk_billing_screen.dart';

void main() {
  test('exposes expected F62 routePath constant', () {
    expect(F62ZkBillingScreen.routePath, '/vipro-prod/f62-zk-billing');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F62ZkBillingScreen(initialState: F62ViewState.loading)));
    expect(find.byKey(const Key('f62_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F62ZkBillingScreen(initialState: F62ViewState.empty, initialVouchers: []),
      ),
    );
    expect(find.byKey(const Key('f62_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F62ZkBillingScreen(initialState: F62ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f62_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f62_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Privacy Pro - 120 cr'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE62_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F62ZkBillingScreen(initialState: F62ViewState.degraded)));
    expect(find.byKey(const Key('f62_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF62ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and mints commitment and toggles blinding', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F62ZkBillingScreen(initialState: F62ViewState.ready)));
    expect(find.byKey(const Key('f62_summary_card')), findsOneWidget);
    expect(find.text('Tier Credits: 120'), findsOneWidget);
    expect(find.text('Blinding On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f62_mint_button')));
    await tester.pumpAndSettle();
    expect(find.text('Tier Credits: 150'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f62_blind_metadata_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Blinding Off'), findsOneWidget);
  });
}
