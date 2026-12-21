// Part of #3 (R28-F65)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f65_openwrt_image/f65_openwrt_image_screen.dart';

void main() {
  test('exposes expected F65 routePath constant', () {
    expect(F65OpenWrtImageScreen.routePath, '/vipro-prod/f65-openwrt-image');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F65OpenWrtImageScreen(initialState: F65ViewState.loading)));
    expect(find.byKey(const Key('f65_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F65OpenWrtImageScreen(initialState: F65ViewState.empty, initialImages: []),
      ),
    );
    expect(find.byKey(const Key('f65_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F65OpenWrtImageScreen(initialState: F65ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f65_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f65_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('OpenWrt 23.05.4'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE65_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F65OpenWrtImageScreen(initialState: F65ViewState.degraded)));
    expect(find.byKey(const Key('f65_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF65ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and selects image and verifies SHA-256 signature', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F65OpenWrtImageScreen(initialState: F65ViewState.ready)));
    expect(find.byKey(const Key('f65_summary_card')), findsOneWidget);
    expect(find.text('OpenWrt 23.05.4'), findsOneWidget);
    expect(find.text('SHA-256 Verified'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f65_select_gl-ax1800')));
    await tester.pumpAndSettle();
    expect(find.text('SHA-256 Unverified'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f65_verify_button')));
    await tester.pumpAndSettle();
    expect(find.text('SHA-256 Verified'), findsOneWidget);
  });
}
