// Part of #3 (R28-F67)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f67_bandwidth_quota/f67_bandwidth_quota_screen.dart';

void main() {
  test('exposes expected F67 routePath constant', () {
    expect(F67BandwidthQuotaScreen.routePath, '/vipro-prod/f67-bandwidth-quota');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F67BandwidthQuotaScreen(initialState: F67ViewState.loading)));
    expect(find.byKey(const Key('f67_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F67BandwidthQuotaScreen(initialState: F67ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f67_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F67BandwidthQuotaScreen(initialState: F67ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f67_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f67_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('2026-12-21 00:00 UTC - 142 GB'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE67_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F67BandwidthQuotaScreen(initialState: F67ViewState.degraded)));
    expect(find.byKey(const Key('f67_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF67ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and raises quota cap and toggles throttle', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F67BandwidthQuotaScreen(initialState: F67ViewState.ready)));
    expect(find.byKey(const Key('f67_summary_card')), findsOneWidget);
    expect(find.text('Quota Cap: 500 GB'), findsOneWidget);
    expect(find.text('Throttle Off'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f67_raise_cap_button')));
    await tester.pumpAndSettle();
    expect(find.text('Quota Cap: 600 GB'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f67_throttle_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Throttle On'), findsOneWidget);
  });
}
