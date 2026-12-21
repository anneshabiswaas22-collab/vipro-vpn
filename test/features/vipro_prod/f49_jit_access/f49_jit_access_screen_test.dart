// Part of #3 (R28-F49)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f49_jit_access/f49_jit_access_screen.dart';

void main() {
  test('exposes expected F49 routePath constant', () {
    expect(F49JitAccessScreen.routePath, '/vipro-prod/f49-jit-access');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F49JitAccessScreen(initialState: F49ViewState.loading)));
    expect(find.byKey(const Key('f49_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F49JitAccessScreen(initialState: F49ViewState.empty, initialRequests: []),
      ),
    );
    expect(find.byKey(const Key('f49_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F49JitAccessScreen(initialState: F49ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f49_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f49_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.textContaining('prod-k8s-admin'), findsOneWidget);
  });

  testWidgets('renders degraded banner with OWN05_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F49JitAccessScreen(initialState: F49ViewState.degraded)));
    expect(find.byKey(const Key('f49_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF49ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and approves pending request', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F49JitAccessScreen(initialState: F49ViewState.ready)));
    expect(find.byKey(const Key('f49_summary_card')), findsOneWidget);
    expect(find.text('1 Pending'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f49_toggle_jit-1')));
    await tester.pumpAndSettle();

    expect(find.text('0 Pending'), findsOneWidget);
    expect(find.textContaining('Approved prod-k8s-admin for ananya.rao'), findsOneWidget);
  });
}
