// Part of #3 (R28-F50)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f50_multihop_exit/f50_multihop_exit_screen.dart';

void main() {
  test('exposes expected F50 routePath constant', () {
    expect(F50MultihopExitScreen.routePath, '/vipro-prod/f50-multihop-exit');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F50MultihopExitScreen(initialState: F50ViewState.loading)));
    expect(find.byKey(const Key('f50_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F50MultihopExitScreen(initialState: F50ViewState.empty, initialChains: []),
      ),
    );
    expect(find.byKey(const Key('f50_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F50MultihopExitScreen(initialState: F50ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f50_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f50_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.textContaining('nordic-shield'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE50_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F50MultihopExitScreen(initialState: F50ViewState.degraded)));
    expect(find.byKey(const Key('f50_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF50ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state with RAM-only badge and triggers failover', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F50MultihopExitScreen(initialState: F50ViewState.ready)));
    expect(find.byKey(const Key('f50_summary_card')), findsOneWidget);
    expect(find.byKey(const Key('f50_ram_only_badge')), findsOneWidget);
    expect(find.text('SE -> CH'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f50_failover_button')));
    await tester.pumpAndSettle();

    expect(find.text('CH -> IS'), findsOneWidget);
    expect(find.textContaining('Active chain switched to CH -> IS'), findsOneWidget);
  });
}
