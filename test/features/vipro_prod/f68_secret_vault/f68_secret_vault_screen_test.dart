// Part of #3 (R28-F68)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f68_secret_vault/f68_secret_vault_screen.dart';

void main() {
  test('exposes expected F68 routePath constant', () {
    expect(F68SecretVaultScreen.routePath, '/vipro-prod/f68-secret-vault');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F68SecretVaultScreen(initialState: F68ViewState.loading)));
    expect(find.byKey(const Key('f68_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F68SecretVaultScreen(initialState: F68ViewState.empty, initialSecrets: []),
      ),
    );
    expect(find.byKey(const Key('f68_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F68SecretVaultScreen(initialState: F68ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f68_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f68_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('team/prod-gateway - AES-256-GCM'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE68_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F68SecretVaultScreen(initialState: F68ViewState.degraded)));
    expect(find.byKey(const Key('f68_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF68ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and tightens cadence and toggles auto-rotate', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F68SecretVaultScreen(initialState: F68ViewState.ready)));
    expect(find.byKey(const Key('f68_summary_card')), findsOneWidget);
    expect(find.text('Cadence: 30d'), findsOneWidget);
    expect(find.text('Auto-Rotate On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f68_cadence_button')));
    await tester.pumpAndSettle();
    expect(find.text('Cadence: 23d'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f68_autorotate_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Auto-Rotate Off'), findsOneWidget);
  });
}
