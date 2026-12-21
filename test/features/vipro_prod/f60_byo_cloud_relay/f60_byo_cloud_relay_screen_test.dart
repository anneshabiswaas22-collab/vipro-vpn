// Part of #3 (R28-F60)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f60_byo_cloud_relay/f60_byo_cloud_relay_screen.dart';

void main() {
  test('exposes expected F60 routePath constant', () {
    expect(F60ByoCloudRelayScreen.routePath, '/vipro-prod/f60-byo-cloud-relay');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F60ByoCloudRelayScreen(initialState: F60ViewState.loading)));
    expect(find.byKey(const Key('f60_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F60ByoCloudRelayScreen(initialState: F60ViewState.empty, initialTargets: []),
      ),
    );
    expect(find.byKey(const Key('f60_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F60ByoCloudRelayScreen(initialState: F60ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f60_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f60_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('AWS - us-east-1'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE60_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F60ByoCloudRelayScreen(initialState: F60ViewState.degraded)));
    expect(find.byKey(const Key('f60_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF60ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and deploys Hetzner relay and toggles auto-destroy', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F60ByoCloudRelayScreen(initialState: F60ViewState.ready)));
    expect(find.byKey(const Key('f60_summary_card')), findsOneWidget);
    expect(find.text('AWS: us-east-1'), findsOneWidget);
    expect(find.text('Auto-Destroy On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f60_deploy_hetzner_button')));
    await tester.pumpAndSettle();
    expect(find.text('Hetzner: fsn1'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f60_auto_destroy_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Keep Alive'), findsOneWidget);
  });
}
