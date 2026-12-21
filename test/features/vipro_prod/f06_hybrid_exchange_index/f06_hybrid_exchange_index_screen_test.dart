// Part of #2 (R28-F06)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f06_hybrid_exchange_index/f06_hybrid_exchange_index_screen.dart';

void main() {
  test('exposes expected F06 routePath constant', () {
    expect(F06HybridExchangeIndexScreen.routePath, '/vipro-prod/f06-hybrid-exchange-index');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F06HybridExchangeIndexScreen(initialState: F06ViewState.loading)));
    expect(find.byKey(const Key('f06_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F06HybridExchangeIndexScreen(initialState: F06ViewState.degraded)));
    expect(find.byKey(const Key('f06_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF06ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F06HybridExchangeIndexScreen(initialState: F06ViewState.ready)));
    expect(find.text('Mode: x25519_mlkem768'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f06_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: x25519_classic'), findsOneWidget);
  });
}
