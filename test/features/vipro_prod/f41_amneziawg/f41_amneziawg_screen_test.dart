// Part of #2 (R28-F41), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f41_amneziawg/f41_amneziawg_screen.dart';

void main() {
  test('exposes expected F41 routePath constant', () {
    expect(F41AmneziaWgScreen.routePath, '/vipro-prod/f41-amneziawg');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F41AmneziaWgScreen(initialState: F41ViewState.loading)));
    expect(find.byKey(const Key('f41_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F41AmneziaWgScreen(initialState: F41ViewState.empty, initialProfiles: []),
      ),
    );
    expect(find.byKey(const Key('f41_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F41AmneziaWgScreen(initialState: F41ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f41_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f41_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Stealth Default'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE41_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F41AmneziaWgScreen(initialState: F41ViewState.degraded)));
    expect(find.byKey(const Key('f41_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF41ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state telemetry and applies junk-packet profile', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F41AmneziaWgScreen(initialState: F41ViewState.ready)));
    expect(find.byKey(const Key('f41_pmtu_badge')), findsOneWidget);
    expect(find.byKey(const Key('f41_bypass_rate')), findsOneWidget);

    await tester.enterText(find.byKey(const Key('f41_jc_input')), '6');
    await tester.enterText(find.byKey(const Key('f41_s1_input')), '40');
    await tester.tap(find.byKey(const Key('f41_apply_button')));
    await tester.pumpAndSettle();

    expect(find.textContaining('Applied Jc=6'), findsOneWidget);
    expect(find.text('Custom Profile #1'), findsOneWidget);
  });
}
