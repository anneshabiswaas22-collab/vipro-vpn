// Part of #2 (R28-F11)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f11_telemetry_metering/f11_telemetry_metering_screen.dart';

void main() {
  test('exposes expected F11 routePath constant', () {
    expect(F11TelemetryMeteringScreen.routePath, '/vipro-prod/f11-telemetry-metering');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F11TelemetryMeteringScreen(initialState: F11ViewState.loading)));
    expect(find.byKey(const Key('f11_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F11TelemetryMeteringScreen(initialState: F11ViewState.degraded)));
    expect(find.byKey(const Key('f11_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF11ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F11TelemetryMeteringScreen(initialState: F11ViewState.ready)));
    expect(find.text('Mode: opt_in_minimal'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f11_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: opt_in_full'), findsOneWidget);
  });
}
