// Part of #3 (R28-F57)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f57_4via6_router/f57_4via6_router_screen.dart';

void main() {
  test('exposes expected F57 routePath constant', () {
    expect(F57FourViaSixRouterScreen.routePath, '/vipro-prod/f57-4via6-router');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F57FourViaSixRouterScreen(initialState: F57ViewState.loading)));
    expect(find.byKey(const Key('f57_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F57FourViaSixRouterScreen(initialState: F57ViewState.empty, initialTranslations: []),
      ),
    );
    expect(find.byKey(const Key('f57_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F57FourViaSixRouterScreen(initialState: F57ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f57_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f57_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Site 101 - 192.168.1.0/24'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE57_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F57FourViaSixRouterScreen(initialState: F57ViewState.degraded)));
    expect(find.byKey(const Key('f57_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF57ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and updates site ID and auto-translate toggle', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F57FourViaSixRouterScreen(initialState: F57ViewState.ready)));
    expect(find.byKey(const Key('f57_summary_card')), findsOneWidget);
    expect(find.text('Site ID: 101'), findsOneWidget);
    expect(find.text('Auto-Translate On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f57_cycle_site_button')));
    await tester.pumpAndSettle();
    expect(find.text('Site ID: 102'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f57_auto_translate_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Auto-Translate Off'), findsOneWidget);
  });
}
