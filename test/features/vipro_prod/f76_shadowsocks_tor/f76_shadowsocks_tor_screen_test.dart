// Part of #3 (R28-F76)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f76_shadowsocks_tor/f76_shadowsocks_tor_screen.dart';

void main() {
  test('exposes expected F76 routePath constant', () {
    expect(F76ShadowsocksTorScreen.routePath, '/vipro-prod/f76-shadowsocks-tor');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F76ShadowsocksTorScreen(initialState: F76ViewState.loading)));
    expect(find.byKey(const Key('f76_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F76ShadowsocksTorScreen(initialState: F76ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f76_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F76ShadowsocksTorScreen(initialState: F76ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f76_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f76_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('hel-ss-bridge-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE76_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F76ShadowsocksTorScreen(initialState: F76ViewState.degraded)));
    expect(find.byKey(const Key('f76_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF76ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles obfs mode and transport', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F76ShadowsocksTorScreen(initialState: F76ViewState.ready)));
    expect(find.byKey(const Key('f76_summary_card')), findsOneWidget);
    expect(find.text('Obfs: obfs4'), findsOneWidget);
    expect(find.text('Transport: shadowsocks-aead'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f76_cycle_obfs_button')));
    await tester.pumpAndSettle();
    expect(find.text('Obfs: snowflake'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f76_cycle_transport_button')));
    await tester.pumpAndSettle();
    expect(find.text('Transport: tor-bridge'), findsOneWidget);
  });
}
