// Part of #3 (R28-F75)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f75_captcha_scorer/f75_captcha_scorer_screen.dart';

void main() {
  test('exposes expected F75 routePath constant', () {
    expect(F75CaptchaScorerScreen.routePath, '/vipro-prod/f75-captcha-scorer');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F75CaptchaScorerScreen(initialState: F75ViewState.loading)));
    expect(find.byKey(const Key('f75_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F75CaptchaScorerScreen(initialState: F75ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f75_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F75CaptchaScorerScreen(initialState: F75ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f75_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f75_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('sgp-exit-01 - Score 92'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE75_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F75CaptchaScorerScreen(initialState: F75ViewState.degraded)));
    expect(find.byKey(const Key('f75_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF75ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and raises threshold and toggles auto-quarantine', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F75CaptchaScorerScreen(initialState: F75ViewState.ready)));
    expect(find.byKey(const Key('f75_summary_card')), findsOneWidget);
    expect(find.text('Threshold: 70'), findsOneWidget);
    expect(find.text('Auto-Quarantine On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f75_raise_threshold_button')));
    await tester.pumpAndSettle();
    expect(find.text('Threshold: 75'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f75_auto_quarantine_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Auto-Quarantine Off'), findsOneWidget);
  });
}
