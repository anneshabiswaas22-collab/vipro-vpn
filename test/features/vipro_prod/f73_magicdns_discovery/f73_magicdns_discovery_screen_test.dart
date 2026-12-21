// Part of #3 (R28-F73)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f73_magicdns_discovery/f73_magicdns_discovery_screen.dart';

void main() {
  test('exposes expected F73 routePath constant', () {
    expect(F73MagicdnsDiscoveryScreen.routePath, '/vipro-prod/f73-magicdns-discovery');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F73MagicdnsDiscoveryScreen(initialState: F73ViewState.loading)));
    expect(find.byKey(const Key('f73_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F73MagicdnsDiscoveryScreen(initialState: F73ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f73_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F73MagicdnsDiscoveryScreen(initialState: F73ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f73_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f73_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('api-gw.vipro.internal'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE73_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F73MagicdnsDiscoveryScreen(initialState: F73ViewState.degraded)));
    expect(find.byKey(const Key('f73_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF73ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and updates zone suffix and TTL', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F73MagicdnsDiscoveryScreen(initialState: F73ViewState.ready)));
    expect(find.byKey(const Key('f73_summary_card')), findsOneWidget);
    expect(find.text('Zone: vipro.internal'), findsOneWidget);
    expect(find.text('TTL: 60s'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f73_cycle_zone_button')));
    await tester.pumpAndSettle();
    expect(find.text('Zone: mesh.local'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f73_bump_ttl_button')));
    await tester.pumpAndSettle();
    expect(find.text('TTL: 90s'), findsOneWidget);
  });
}
