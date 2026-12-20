// Part of #2 (R28-F39), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f39_standalone_desktop/f39_standalone_desktop_screen.dart';

void main() {
  test('exposes expected F39 routePath constant', () {
    expect(F39StandaloneDesktopScreen.routePath, '/vipro-prod/f39-standalone-desktop');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F39StandaloneDesktopScreen(initialState: F39ViewState.loading)));
    expect(find.byKey(const Key('f39_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F39StandaloneDesktopScreen(initialState: F39ViewState.empty, initialQueue: []),
      ),
    );
    expect(find.byKey(const Key('f39_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F39StandaloneDesktopScreen(initialState: F39ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f39_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f39_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('policy.snapshot.delta'), findsOneWidget);
  });

  testWidgets('renders degraded banner with COL22_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F39StandaloneDesktopScreen(initialState: F39ViewState.degraded)));
    expect(find.byKey(const Key('f39_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF39ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('switches OS bridge and flushes delta queue', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F39StandaloneDesktopScreen(initialState: F39ViewState.ready)));
    expect(find.text('policy.snapshot.delta'), findsOneWidget);

    await tester.tap(find.text('nftables'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Selected OS bridge: nftables'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f39_flush_button')));
    await tester.pumpAndSettle();
    expect(find.text('synced'), findsNWidgets(2));
  });
}
