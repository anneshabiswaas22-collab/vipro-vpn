// Part of #2 (R28-F38), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f38_standalone_web/f38_standalone_web_screen.dart';

void main() {
  test('exposes expected F38 routePath constant', () {
    expect(F38StandaloneWebScreen.routePath, '/vipro-prod/f38-standalone-web');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F38StandaloneWebScreen(initialState: F38ViewState.loading)));
    expect(find.byKey(const Key('f38_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F38StandaloneWebScreen(initialState: F38ViewState.empty, initialSteps: []),
      ),
    );
    expect(find.byKey(const Key('f38_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F38StandaloneWebScreen(initialState: F38ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f38_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f38_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.byKey(const Key('f38_onboarding_card')), findsOneWidget);
  });

  testWidgets('renders degraded banner with OWN13_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F38StandaloneWebScreen(initialState: F38ViewState.degraded)));
    expect(find.byKey(const Key('f38_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF38ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('switches route tabs and updates onboarding progress', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F38StandaloneWebScreen(initialState: F38ViewState.ready)));
    expect(find.text('Overview (/overview)'), findsOneWidget);
    expect(find.text('50%'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f38_tab_/fleet')));
    await tester.pumpAndSettle();
    expect(find.text('Fleet (/fleet)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f38_step_ob-3')));
    await tester.pumpAndSettle();
    expect(find.text('75%'), findsOneWidget);
  });
}
