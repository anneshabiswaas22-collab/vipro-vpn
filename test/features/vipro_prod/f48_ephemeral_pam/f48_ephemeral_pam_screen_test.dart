// Part of #3 (R28-F48)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f48_ephemeral_pam/f48_ephemeral_pam_screen.dart';

void main() {
  test('exposes expected F48 routePath constant', () {
    expect(F48EphemeralPamScreen.routePath, '/vipro-prod/f48-ephemeral-pam');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F48EphemeralPamScreen(initialState: F48ViewState.loading)));
    expect(find.byKey(const Key('f48_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F48EphemeralPamScreen(initialState: F48ViewState.empty, initialSessions: []),
      ),
    );
    expect(find.byKey(const Key('f48_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F48EphemeralPamScreen(initialState: F48ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f48_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f48_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('prod-bastion-eu-01'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE48_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F48EphemeralPamScreen(initialState: F48ViewState.degraded)));
    expect(find.byKey(const Key('f48_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF48ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and revokes active session', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F48EphemeralPamScreen(initialState: F48ViewState.ready)));
    expect(find.byKey(const Key('f48_summary_card')), findsOneWidget);
    expect(find.text('prod-bastion-eu-01'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f48_toggle_pam-1')));
    await tester.pumpAndSettle();

    expect(find.textContaining('Revoked cert and sealed asciicast for prod-bastion-eu-01'), findsOneWidget);
  });
}
