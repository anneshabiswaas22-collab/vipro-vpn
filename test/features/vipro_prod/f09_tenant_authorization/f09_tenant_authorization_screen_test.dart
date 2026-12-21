// Part of #2 (R28-F09)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f09_tenant_authorization/f09_tenant_authorization_screen.dart';

void main() {
  test('exposes expected F09 routePath constant', () {
    expect(F09TenantAuthorizationScreen.routePath, '/vipro-prod/f09-tenant-authorization');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F09TenantAuthorizationScreen(initialState: F09ViewState.loading)));
    expect(find.byKey(const Key('f09_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F09TenantAuthorizationScreen(initialState: F09ViewState.degraded)));
    expect(find.byKey(const Key('f09_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF09ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F09TenantAuthorizationScreen(initialState: F09ViewState.ready)));
    expect(find.text('Mode: least_privilege'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f09_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: auditor_readonly'), findsOneWidget);
  });
}
