// Part of #3 (R28-F77)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f77_airgap_appliance/f77_airgap_appliance_screen.dart';

void main() {
  test('exposes expected F77 routePath constant', () {
    expect(F77AirgapApplianceScreen.routePath, '/vipro-prod/f77-airgap-appliance');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F77AirgapApplianceScreen(initialState: F77ViewState.loading)));
    expect(find.byKey(const Key('f77_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F77AirgapApplianceScreen(initialState: F77ViewState.empty, initialEntries: []),
      ),
    );
    expect(find.byKey(const Key('f77_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F77AirgapApplianceScreen(initialState: F77ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f77_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f77_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('control-plane-2026.12.tar.zst (tier-1:full-airgap)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE77_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F77AirgapApplianceScreen(initialState: F77ViewState.degraded)));
    expect(find.byKey(const Key('f77_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF77ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles isolation tier and toggles air-gap lock', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F77AirgapApplianceScreen(initialState: F77ViewState.ready)));
    expect(find.byKey(const Key('f77_summary_card')), findsOneWidget);
    expect(find.text('Tier: tier-1:full-airgap'), findsOneWidget);
    expect(find.text('Checksum: sha256:9f4e2a8c1b7d'), findsOneWidget);
    expect(find.text('Air-Gap Locked'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f77_cycle_tier_button')));
    await tester.pumpAndSettle();
    expect(find.text('Tier: tier-2:data-diode'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f77_strict_lock_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Import Open'), findsOneWidget);
  });
}
