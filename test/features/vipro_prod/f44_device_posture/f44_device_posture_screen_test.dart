// Part of #3 (R28-F44)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f44_device_posture/f44_device_posture_screen.dart';

void main() {
  test('exposes expected F44 routePath constant', () {
    expect(F44DevicePostureScreen.routePath, '/vipro-prod/f44-device-posture');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F44DevicePostureScreen(initialState: F44ViewState.loading)));
    expect(find.byKey(const Key('f44_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F44DevicePostureScreen(initialState: F44ViewState.empty, initialDevices: []),
      ),
    );
    expect(find.byKey(const Key('f44_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F44DevicePostureScreen(initialState: F44ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f44_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f44_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('laptop-fra-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE44_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F44DevicePostureScreen(initialState: F44ViewState.degraded)));
    expect(find.byKey(const Key('f44_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF44ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and quarantines a compliant device', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F44DevicePostureScreen(initialState: F44ViewState.ready)));
    expect(find.byKey(const Key('f44_posture_summary')), findsOneWidget);
    expect(find.text('laptop-fra-01'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f44_quarantine_dev-1')));
    await tester.pumpAndSettle();

    expect(find.textContaining('laptop-fra-01 moved to quarantine'), findsOneWidget);
  });
}
