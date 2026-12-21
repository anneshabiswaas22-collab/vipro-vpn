// Part of #3 (R28-F70)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f70_compliance_geofence/f70_compliance_geofence_screen.dart';

void main() {
  test('exposes expected F70 routePath constant', () {
    expect(F70ComplianceGeofenceScreen.routePath, '/vipro-prod/f70-compliance-geofence');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F70ComplianceGeofenceScreen(initialState: F70ViewState.loading)));
    expect(find.byKey(const Key('f70_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F70ComplianceGeofenceScreen(initialState: F70ViewState.empty, initialPolicies: []),
      ),
    );
    expect(find.byKey(const Key('f70_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F70ComplianceGeofenceScreen(initialState: F70ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f70_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f70_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('GDPR - EU-Central (Frankfurt)'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE70_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F70ComplianceGeofenceScreen(initialState: F70ViewState.degraded)));
    expect(find.byKey(const Key('f70_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF70ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles framework and toggles drift block', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F70ComplianceGeofenceScreen(initialState: F70ViewState.ready)));
    expect(find.byKey(const Key('f70_summary_card')), findsOneWidget);
    expect(find.text('Framework: GDPR'), findsOneWidget);
    expect(find.text('Drift Block On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f70_framework_button')));
    await tester.pumpAndSettle();
    expect(find.text('Framework: HIPAA'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f70_drift_block_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Drift Block Off'), findsOneWidget);
  });
}
