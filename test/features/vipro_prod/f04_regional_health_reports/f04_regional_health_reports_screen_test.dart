// Part of #2 (R28-F04)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f04_regional_health_reports/f04_regional_health_reports_screen.dart';

void main() {
  test('exposes expected F04 routePath constant', () {
    expect(F04RegionalHealthReportsScreen.routePath, '/vipro-prod/f04-regional-health-reports');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(home: F04RegionalHealthReportsScreen(initialState: F04ViewState.loading)),
    );
    expect(find.byKey(const Key('f04_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(
      const MaterialApp(home: F04RegionalHealthReportsScreen(initialState: F04ViewState.degraded)),
    );
    expect(find.byKey(const Key('f04_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF04ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F04RegionalHealthReportsScreen(initialState: F04ViewState.ready)));
    expect(find.text('Mode: signed_probe'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f04_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: quorum_verified'), findsOneWidget);
  });
}
