// Part of #3 (R28-F51)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f51_doq_rpz_shield/f51_doq_rpz_shield_screen.dart';

void main() {
  test('exposes expected F51 routePath constant', () {
    expect(F51DoqRpzShieldScreen.routePath, '/vipro-prod/f51-doq-rpz-shield');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F51DoqRpzShieldScreen(initialState: F51ViewState.loading)));
    expect(find.byKey(const Key('f51_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F51DoqRpzShieldScreen(initialState: F51ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f51_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F51DoqRpzShieldScreen(initialState: F51ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f51_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f51_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('tracker.adnet.example'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE51_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F51DoqRpzShieldScreen(initialState: F51ViewState.degraded)));
    expect(find.byKey(const Key('f51_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF51ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and toggles 1-click allowlist', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F51DoqRpzShieldScreen(initialState: F51ViewState.ready)));
    expect(find.byKey(const Key('f51_summary_card')), findsOneWidget);
    expect(find.text('2 Blocked'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f51_toggle_rpz-1')));
    await tester.pumpAndSettle();

    expect(find.text('1 Blocked'), findsOneWidget);
    expect(find.textContaining('Allowlisted tracker.adnet.example'), findsOneWidget);
  });
}
