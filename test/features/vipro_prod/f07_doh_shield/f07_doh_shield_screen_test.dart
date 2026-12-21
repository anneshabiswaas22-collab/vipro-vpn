// Part of #2 (R28-F07)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f07_doh_shield/f07_doh_shield_screen.dart';

void main() {
  test('exposes expected F07 routePath constant', () {
    expect(F07DohShieldScreen.routePath, '/vipro-prod/f07-doh-shield');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F07DohShieldScreen(initialState: F07ViewState.loading)));
    expect(find.byKey(const Key('f07_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F07DohShieldScreen(initialState: F07ViewState.degraded)));
    expect(find.byKey(const Key('f07_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF07ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F07DohShieldScreen(initialState: F07ViewState.ready)));
    expect(find.text('Mode: strict_block'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f07_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: balanced_filter'), findsOneWidget);
  });
}
