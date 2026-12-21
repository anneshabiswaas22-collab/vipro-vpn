// Part of #3 (R28-F43)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f43_rebac_acl/f43_rebac_acl_screen.dart';

void main() {
  test('exposes expected F43 routePath constant', () {
    expect(F43RebacAclScreen.routePath, '/vipro-prod/f43-rebac-acl');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F43RebacAclScreen(initialState: F43ViewState.loading)));
    expect(find.byKey(const Key('f43_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F43RebacAclScreen(initialState: F43ViewState.empty, initialTuples: []),
      ),
    );
    expect(find.byKey(const Key('f43_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F43RebacAclScreen(initialState: F43ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f43_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f43_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.textContaining('group:sre-eu'), findsOneWidget);
  });

  testWidgets('renders degraded banner with OWN19_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F43RebacAclScreen(initialState: F43ViewState.degraded)));
    expect(find.byKey(const Key('f43_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF43ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and adds a new tuple rule', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F43RebacAclScreen(initialState: F43ViewState.ready)));
    expect(find.byKey(const Key('f43_policy_summary')), findsOneWidget);
    expect(find.byKey(const Key('f43_zedtoken_badge')), findsOneWidget);

    await tester.enterText(find.byKey(const Key('f43_subject_input')), 'group:netops');
    await tester.enterText(find.byKey(const Key('f43_object_input')), 'vpc:staging-eu');
    await tester.tap(find.byKey(const Key('f43_add_tuple_button')));
    await tester.pumpAndSettle();

    expect(find.textContaining('group:netops -> connect -> vpc:staging-eu'), findsOneWidget);
    expect(find.textContaining('ReBAC tuple rule added'), findsOneWidget);
  });
}
