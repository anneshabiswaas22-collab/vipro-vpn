// Part of #3 (R28-F72)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f72_mcp_netops/f72_mcp_netops_screen.dart';

void main() {
  test('exposes expected F72 routePath constant', () {
    expect(F72McpNetopsScreen.routePath, '/vipro-prod/f72-mcp-netops');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F72McpNetopsScreen(initialState: F72ViewState.loading)));
    expect(find.byKey(const Key('f72_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F72McpNetopsScreen(initialState: F72ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f72_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F72McpNetopsScreen(initialState: F72ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f72_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f72_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('list_mesh_peers (Read-only)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE72_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F72McpNetopsScreen(initialState: F72ViewState.degraded)));
    expect(find.byKey(const Key('f72_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF72ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles scope and toggles mutate approval', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F72McpNetopsScreen(initialState: F72ViewState.ready)));
    expect(find.byKey(const Key('f72_summary_card')), findsOneWidget);
    expect(find.text('Scope: read:topology'), findsOneWidget);
    expect(find.text('Mutate Gated'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f72_cycle_scope_button')));
    await tester.pumpAndSettle();
    expect(find.text('Scope: read:metrics'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f72_mutate_approval_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Mutate Open'), findsOneWidget);
  });
}
