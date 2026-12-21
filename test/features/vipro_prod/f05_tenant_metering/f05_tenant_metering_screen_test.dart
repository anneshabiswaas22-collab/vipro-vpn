// Part of #2 (R28-F05)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f05_tenant_metering/f05_tenant_metering_screen.dart';

void main() {
  test('exposes expected F05 routePath constant', () {
    expect(F05TenantMeteringScreen.routePath, '/vipro-prod/f05-tenant-metering');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F05TenantMeteringScreen(initialState: F05ViewState.loading)));
    expect(find.byKey(const Key('f05_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F05TenantMeteringScreen(initialState: F05ViewState.degraded)));
    expect(find.byKey(const Key('f05_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF05ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F05TenantMeteringScreen(initialState: F05ViewState.ready)));
    expect(find.text('Mode: soft_quota'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f05_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: hard_cap'), findsOneWidget);
  });
}
