// Part of #3 (R28-F54)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f54_fido2_mfa/f54_fido2_mfa_screen.dart';

void main() {
  test('exposes expected F54 routePath constant', () {
    expect(F54Fido2MfaScreen.routePath, '/vipro-prod/f54-fido2-mfa');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F54Fido2MfaScreen(initialState: F54ViewState.loading)));
    expect(find.byKey(const Key('f54_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F54Fido2MfaScreen(initialState: F54ViewState.empty, initialAuthenticators: []),
      ),
    );
    expect(find.byKey(const Key('f54_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F54Fido2MfaScreen(initialState: F54ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f54_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f54_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('YubiKey 5C NFC'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE54_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F54Fido2MfaScreen(initialState: F54ViewState.degraded)));
    expect(find.byKey(const Key('f54_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF54ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and binds backup key', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F54Fido2MfaScreen(initialState: F54ViewState.ready)));
    expect(find.byKey(const Key('f54_summary_card')), findsOneWidget);
    expect(find.text('2/3 Bound'), findsOneWidget);
    expect(find.text('YubiKey 5C NFC'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('f54_toggle_auth-3')));
    await tester.tap(find.byKey(const Key('f54_toggle_auth-3')));
    await tester.pumpAndSettle();
    expect(find.text('3/3 Bound'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f54_verify_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Hardware MFA assertion verified for 3 bound'), findsOneWidget);
  });
}
