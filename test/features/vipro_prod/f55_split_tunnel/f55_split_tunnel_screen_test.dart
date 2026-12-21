// Part of #3 (R28-F55)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f55_split_tunnel/f55_split_tunnel_screen.dart';

void main() {
  test('exposes expected F55 routePath constant', () {
    expect(F55SplitTunnelScreen.routePath, '/vipro-prod/f55-split-tunnel');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F55SplitTunnelScreen(initialState: F55ViewState.loading)));
    expect(find.byKey(const Key('f55_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F55SplitTunnelScreen(initialState: F55ViewState.empty, initialApps: []),
      ),
    );
    expect(find.byKey(const Key('f55_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F55SplitTunnelScreen(initialState: F55ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f55_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f55_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Local LAN Printing'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE55_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F55SplitTunnelScreen(initialState: F55ViewState.degraded)));
    expect(find.byKey(const Key('f55_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF55ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and switches mode and toggles app', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F55SplitTunnelScreen(initialState: F55ViewState.ready)));
    expect(find.byKey(const Key('f55_summary_card')), findsOneWidget);
    expect(find.text('Mode: exclude'), findsOneWidget);
    expect(find.text('2/3 Selected'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f55_mode_include')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: include'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f55_toggle_app-2')));
    await tester.pumpAndSettle();
    expect(find.text('3/3 Selected'), findsOneWidget);
  });
}
