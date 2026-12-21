// Part of #3 (R28-F64)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f64_battery_wg/f64_battery_wg_screen.dart';

void main() {
  test('exposes expected F64 routePath constant', () {
    expect(F64BatteryWgScreen.routePath, '/vipro-prod/f64-battery-wg');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F64BatteryWgScreen(initialState: F64ViewState.loading)));
    expect(find.byKey(const Key('f64_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F64BatteryWgScreen(initialState: F64ViewState.empty, initialProfiles: []),
      ),
    );
    expect(find.byKey(const Key('f64_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F64BatteryWgScreen(initialState: F64ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f64_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f64_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Balanced'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE64_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F64BatteryWgScreen(initialState: F64ViewState.degraded)));
    expect(find.byKey(const Key('f64_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF64ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles power mode and toggles idle sleep', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F64BatteryWgScreen(initialState: F64ViewState.ready)));
    expect(find.byKey(const Key('f64_summary_card')), findsOneWidget);
    expect(find.text('Mode: Balanced'), findsOneWidget);
    expect(find.text('Keepalive: 45s'), findsOneWidget);
    expect(find.text('Idle Sleep: 180s'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f64_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: Eco'), findsOneWidget);
    expect(find.text('Keepalive: 120s'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f64_adaptive_sleep_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Idle Sleep Off'), findsOneWidget);
  });
}
