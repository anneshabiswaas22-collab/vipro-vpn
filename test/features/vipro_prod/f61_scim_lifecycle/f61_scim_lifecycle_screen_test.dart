// Part of #3 (R28-F61)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f61_scim_lifecycle/f61_scim_lifecycle_screen.dart';

void main() {
  test('exposes expected F61 routePath constant', () {
    expect(F61ScimLifecycleScreen.routePath, '/vipro-prod/f61-scim-lifecycle');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F61ScimLifecycleScreen(initialState: F61ViewState.loading)));
    expect(find.byKey(const Key('f61_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F61ScimLifecycleScreen(initialState: F61ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f61_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F61ScimLifecycleScreen(initialState: F61ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f61_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f61_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Okta Workforce (SCIM 2.0 + SAML)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE61_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F61ScimLifecycleScreen(initialState: F61ViewState.degraded)));
    expect(find.byKey(const Key('f61_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF61ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and revokes peers and toggles auto-revoke', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F61ScimLifecycleScreen(initialState: F61ViewState.ready)));
    expect(find.byKey(const Key('f61_summary_card')), findsOneWidget);
    expect(find.text('Pending Revoke: 4'), findsOneWidget);
    expect(find.text('Auto-Revoke On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f61_revoke_all_button')));
    await tester.pumpAndSettle();
    expect(find.text('Pending Revoke: 0'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f61_auto_revoke_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Manual Revoke'), findsOneWidget);
  });
}
