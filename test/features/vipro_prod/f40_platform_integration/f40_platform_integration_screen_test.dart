// Part of #2 (R28-F40), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f40_platform_integration/f40_platform_integration_screen.dart';

void main() {
  test('exposes expected F40 routePath constant', () {
    expect(F40PlatformIntegrationScreen.routePath, '/vipro-prod/f40-platform-integration');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F40PlatformIntegrationScreen(initialState: F40ViewState.loading)));
    expect(find.byKey(const Key('f40_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F40PlatformIntegrationScreen(initialState: F40ViewState.empty, initialBindings: []),
      ),
    );
    expect(find.byKey(const Key('f40_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F40PlatformIntegrationScreen(initialState: F40ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f40_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f40_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Identity & AuthZ Binding'), findsOneWidget);
  });

  testWidgets('renders standalone fallback banner with OWN05_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F40PlatformIntegrationScreen(initialState: F40ViewState.degraded)));
    expect(find.byKey(const Key('f40_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF40ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state bindings and verifies ZedToken', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F40PlatformIntegrationScreen(initialState: F40ViewState.ready)));
    expect(find.text('Identity & AuthZ Binding'), findsOneWidget);
    expect(find.text('Aether Edge Ingress'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f40_verify_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('ztk-p8-sync-1'), findsWidgets);
  });
}
