// Part of #3 (R28-F78)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f78_wireguard_migrator/f78_wireguard_migrator_screen.dart';

void main() {
  test('exposes expected F78 routePath constant', () {
    expect(F78WireguardMigratorScreen.routePath, '/vipro-prod/f78-wireguard-migrator');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F78WireguardMigratorScreen(initialState: F78ViewState.loading)));
    expect(find.byKey(const Key('f78_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F78WireguardMigratorScreen(initialState: F78ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f78_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F78WireguardMigratorScreen(initialState: F78ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f78_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f78_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('edge-gw-mum-01 (Tailscale)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE78_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F78WireguardMigratorScreen(initialState: F78ViewState.degraded)));
    expect(find.byKey(const Key('f78_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF78ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles platform and toggles dry-run mode', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F78WireguardMigratorScreen(initialState: F78ViewState.ready)));
    expect(find.byKey(const Key('f78_summary_card')), findsOneWidget);
    expect(find.text('Source: Tailscale'), findsOneWidget);
    expect(find.text('Peers: 3'), findsOneWidget);
    expect(find.text('Dry-Run On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f78_cycle_platform_button')));
    await tester.pumpAndSettle();
    expect(find.text('Source: WireGuard (wg-quick)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f78_dry_run_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Live Cutover'), findsOneWidget);
  });
}
