// Part of #3 (R28-F53)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f53_kill_switch/f53_kill_switch_screen.dart';

void main() {
  test('exposes expected F53 routePath constant', () {
    expect(F53KillSwitchScreen.routePath, '/vipro-prod/f53-kill-switch');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F53KillSwitchScreen(initialState: F53ViewState.loading)));
    expect(find.byKey(const Key('f53_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F53KillSwitchScreen(initialState: F53ViewState.empty, initialRules: []),
      ),
    );
    expect(find.byKey(const Key('f53_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F53KillSwitchScreen(initialState: F53ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f53_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f53_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('nftables (wg0)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE53_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F53KillSwitchScreen(initialState: F53ViewState.degraded)));
    expect(find.byKey(const Key('f53_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF53ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and runs IPv6/DNS leak test', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F53KillSwitchScreen(initialState: F53ViewState.ready)));
    expect(find.byKey(const Key('f53_summary_card')), findsOneWidget);
    expect(find.text('3/3 Sealed'), findsOneWidget);
    expect(find.text('nftables (wg0)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f53_leak_test_button')));
    await tester.pumpAndSettle();
    expect(find.text('Passed: 0 IPv6 / 0 DNS leaks'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f53_toggle_rule-1')));
    await tester.pumpAndSettle();
    expect(find.text('2/3 Sealed'), findsOneWidget);
  });
}
