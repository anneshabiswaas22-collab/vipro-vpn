// Part of #2 (R28-F37), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f37_federation/f37_federation_screen.dart';

void main() {
  test('exposes expected F37 routePath constant', () {
    expect(F37FederationScreen.routePath, '/vipro-prod/f37-federation');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F37FederationScreen(initialState: F37ViewState.loading)));
    expect(find.byKey(const Key('f37_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F37FederationScreen(initialState: F37ViewState.empty, initialTrustLinks: [], initialListings: []),
      ),
    );
    expect(find.byKey(const Key('f37_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F37FederationScreen(initialState: F37ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f37_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f37_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('org-nordic-relay'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE37_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F37FederationScreen(initialState: F37ViewState.degraded)));
    expect(find.byKey(const Key('f37_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF37ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and initiates a trust handshake', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F37FederationScreen(initialState: F37ViewState.ready)));
    expect(find.byKey(const Key('f37_handshake_summary')), findsOneWidget);
    expect(find.text('org-nordic-relay'), findsOneWidget);

    await tester.enterText(find.byKey(const Key('f37_peer_org_input')), 'org-eu-alpha');
    await tester.tap(find.byKey(const Key('f37_handshake_button')));
    await tester.pumpAndSettle();

    expect(find.text('org-eu-alpha'), findsOneWidget);
    expect(find.textContaining('Capability handshake initiated'), findsOneWidget);
  });
}
