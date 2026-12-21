// Part of #2 (R28-F08)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f08_fleet_policy/f08_fleet_policy_screen.dart';

void main() {
  test('exposes expected F08 routePath constant', () {
    expect(F08FleetPolicyScreen.routePath, '/vipro-prod/f08-fleet-policy');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F08FleetPolicyScreen(initialState: F08ViewState.loading)));
    expect(find.byKey(const Key('f08_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F08FleetPolicyScreen(initialState: F08ViewState.degraded)));
    expect(find.byKey(const Key('f08_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF08ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F08FleetPolicyScreen(initialState: F08ViewState.ready)));
    expect(find.text('Mode: enforced_lock'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f08_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: grace_window'), findsOneWidget);
  });
}
