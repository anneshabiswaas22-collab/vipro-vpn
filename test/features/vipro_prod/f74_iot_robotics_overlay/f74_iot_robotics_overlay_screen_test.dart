// Part of #3 (R28-F74)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f74_iot_robotics_overlay/f74_iot_robotics_overlay_screen.dart';

void main() {
  test('exposes expected F74 routePath constant', () {
    expect(F74IotRoboticsOverlayScreen.routePath, '/vipro-prod/f74-iot-robotics-overlay');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F74IotRoboticsOverlayScreen(initialState: F74ViewState.loading)));
    expect(find.byKey(const Key('f74_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F74IotRoboticsOverlayScreen(initialState: F74ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f74_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F74IotRoboticsOverlayScreen(initialState: F74ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f74_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f74_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('warehouse-amr-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE74_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F74IotRoboticsOverlayScreen(initialState: F74ViewState.degraded)));
    expect(find.byKey(const Key('f74_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF74ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and raises peer limit and cycles heartbeat', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F74IotRoboticsOverlayScreen(initialState: F74ViewState.ready)));
    expect(find.byKey(const Key('f74_summary_card')), findsOneWidget);
    expect(find.text('Peer Limit: 64'), findsOneWidget);
    expect(find.text('Heartbeat: 500 ms'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f74_raise_peer_limit_button')));
    await tester.pumpAndSettle();
    expect(find.text('Peer Limit: 80'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f74_cycle_heartbeat_button')));
    await tester.pumpAndSettle();
    expect(find.text('Heartbeat: 1000 ms'), findsOneWidget);
  });
}
