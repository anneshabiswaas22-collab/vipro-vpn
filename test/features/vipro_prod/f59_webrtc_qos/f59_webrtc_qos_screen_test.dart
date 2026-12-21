// Part of #3 (R28-F59)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f59_webrtc_qos/f59_webrtc_qos_screen.dart';

void main() {
  test('exposes expected F59 routePath constant', () {
    expect(F59WebRtcQosScreen.routePath, '/vipro-prod/f59-webrtc-qos');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F59WebRtcQosScreen(initialState: F59ViewState.loading)));
    expect(find.byKey(const Key('f59_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F59WebRtcQosScreen(initialState: F59ViewState.empty, initialProfiles: []),
      ),
    );
    expect(find.byKey(const Key('f59_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F59WebRtcQosScreen(initialState: F59ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f59_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f59_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('voice-ef-ultra'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE59_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F59WebRtcQosScreen(initialState: F59ViewState.degraded)));
    expect(find.byKey(const Key('f59_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF59ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and updates FEC ratio and fast-path switch', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F59WebRtcQosScreen(initialState: F59ViewState.ready)));
    expect(find.byKey(const Key('f59_summary_card')), findsOneWidget);
    expect(find.text('FEC: 15%'), findsOneWidget);
    expect(find.text('voice-ef-ultra'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f59_fec_button')));
    await tester.pumpAndSettle();
    expect(find.text('FEC: 20%'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f59_fast_path_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Fast-Path Off'), findsOneWidget);
  });
}
