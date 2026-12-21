// Part of #3 (R28-F66)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f66_mdm_enrollment/f66_mdm_enrollment_screen.dart';

void main() {
  test('exposes expected F66 routePath constant', () {
    expect(F66MdmEnrollmentScreen.routePath, '/vipro-prod/f66-mdm-enrollment');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F66MdmEnrollmentScreen(initialState: F66ViewState.loading)));
    expect(find.byKey(const Key('f66_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F66MdmEnrollmentScreen(initialState: F66ViewState.empty, initialProfiles: []),
      ),
    );
    expect(find.byKey(const Key('f66_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F66MdmEnrollmentScreen(initialState: F66ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f66_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f66_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('Jamf - corp-always-on-macos'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE66_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F66MdmEnrollmentScreen(initialState: F66ViewState.degraded)));
    expect(find.byKey(const Key('f66_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF66ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and cycles MDM vendor and toggles zero-touch policy', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F66MdmEnrollmentScreen(initialState: F66ViewState.ready)));
    expect(find.byKey(const Key('f66_summary_card')), findsOneWidget);
    expect(find.text('Vendor: Jamf'), findsOneWidget);
    expect(find.text('Zero-Touch On'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f66_cycle_vendor_button')));
    await tester.pumpAndSettle();
    expect(find.text('Vendor: Intune'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f66_zero_touch_switch')));
    await tester.pumpAndSettle();
    expect(find.text('Zero-Touch Off'), findsOneWidget);
  });
}
