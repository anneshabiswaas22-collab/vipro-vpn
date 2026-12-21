// Part of #3 (R28-F69)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f69_packet_inspector/f69_packet_inspector_screen.dart';

void main() {
  test('exposes expected F69 routePath constant', () {
    expect(F69PacketInspectorScreen.routePath, '/vipro-prod/f69-packet-inspector');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F69PacketInspectorScreen(initialState: F69ViewState.loading)));
    expect(find.byKey(const Key('f69_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F69PacketInspectorScreen(initialState: F69ViewState.empty, initialFlows: []),
      ),
    );
    expect(find.byKey(const Key('f69_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F69PacketInspectorScreen(initialState: F69ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f69_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f69_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('wg0 -> eu-west-1 - 25%'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE69_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F69PacketInspectorScreen(initialState: F69ViewState.degraded)));
    expect(find.byKey(const Key('f69_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF69ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles sample rate and toggles capture', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F69PacketInspectorScreen(initialState: F69ViewState.ready)));
    expect(find.byKey(const Key('f69_summary_card')), findsOneWidget);
    expect(find.text('Sample Rate: 25%'), findsOneWidget);
    expect(find.text('Capture On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f69_sample_button')));
    await tester.pumpAndSettle();
    expect(find.text('Sample Rate: 50%'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f69_capture_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Capture Off'), findsOneWidget);
  });
}
