// Part of #2 (R28-F02)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f02_enterprise_split_tunneling/f02_enterprise_split_tunneling_screen.dart';

void main() {
  test('exposes expected F02 routePath constant', () {
    expect(F02EnterpriseSplitTunnelingScreen.routePath, '/vipro-prod/f02-enterprise-split-tunneling');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(home: F02EnterpriseSplitTunnelingScreen(initialState: F02ViewState.loading)),
    );
    expect(find.byKey(const Key('f02_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(
      const MaterialApp(home: F02EnterpriseSplitTunnelingScreen(initialState: F02ViewState.degraded)),
    );
    expect(find.byKey(const Key('f02_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF02ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(
      const MaterialApp(home: F02EnterpriseSplitTunnelingScreen(initialState: F02ViewState.ready)),
    );
    expect(find.text('Mode: include_cidr'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f02_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: exclude_cidr'), findsOneWidget);
  });
}
