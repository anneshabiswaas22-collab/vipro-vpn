// Part of #3 (R28-F63)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f63_reverse_connector/f63_reverse_connector_screen.dart';

void main() {
  test('exposes expected F63 routePath constant', () {
    expect(F63ReverseConnectorScreen.routePath, '/vipro-prod/f63-reverse-connector');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F63ReverseConnectorScreen(initialState: F63ViewState.loading)));
    expect(find.byKey(const Key('f63_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F63ReverseConnectorScreen(initialState: F63ViewState.empty, initialRoutes: []),
      ),
    );
    expect(find.byKey(const Key('f63_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F63ReverseConnectorScreen(initialState: F63ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f63_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f63_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Internal Admin Console'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE63_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F63ReverseConnectorScreen(initialState: F63ViewState.degraded)));
    expect(find.byKey(const Key('f63_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF63ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles protocol/port and toggles mTLS', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F63ReverseConnectorScreen(initialState: F63ViewState.ready)));
    expect(find.byKey(const Key('f63_summary_card')), findsOneWidget);
    expect(find.text('HTTPS:8443'), findsOneWidget);
    expect(find.text('mTLS Required'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f63_cycle_protocol_button')));
    await tester.pumpAndSettle();
    expect(find.text('TCP:5432'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f63_mtls_switch')));
    await tester.pumpAndSettle();
    expect(find.text('mTLS Optional'), findsOneWidget);
  });
}
