// Part of #3 (R28-F52)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f52_stealth_amneziawg/f52_stealth_amneziawg_screen.dart';

void main() {
  test('exposes expected F52 routePath constant', () {
    expect(F52StealthAmneziaWgScreen.routePath, '/vipro-prod/f52-stealth-amneziawg');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F52StealthAmneziaWgScreen(initialState: F52ViewState.loading)));
    expect(find.byKey(const Key('f52_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F52StealthAmneziaWgScreen(initialState: F52ViewState.empty, initialProfiles: []),
      ),
    );
    expect(find.byKey(const Key('f52_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F52StealthAmneziaWgScreen(initialState: F52ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f52_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f52_retry_button')));
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('awg-strict-dpi'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE52_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F52StealthAmneziaWgScreen(initialState: F52ViewState.degraded)));
    expect(find.byKey(const Key('f52_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF52ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and updates junk padding and WS/TLS fallback', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F52StealthAmneziaWgScreen(initialState: F52ViewState.ready)));
    expect(find.byKey(const Key('f52_summary_card')), findsOneWidget);
    expect(find.text('Junk Packets: 4'), findsOneWidget);
    expect(find.text('awg-strict-dpi'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f52_padding_button')));
    await tester.pumpAndSettle();
    expect(find.text('Junk Packets: 6'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f52_ws_tls_switch')));
    await tester.pumpAndSettle();
    expect(find.text('WS/TLS Off'), findsOneWidget);
  });
}
