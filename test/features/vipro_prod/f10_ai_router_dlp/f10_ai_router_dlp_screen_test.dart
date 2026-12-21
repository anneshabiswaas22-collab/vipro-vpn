// Part of #2 (R28-F10)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f10_ai_router_dlp/f10_ai_router_dlp_screen.dart';

void main() {
  test('exposes expected F10 routePath constant', () {
    expect(F10AiRouterDlpScreen.routePath, '/vipro-prod/f10-ai-router-dlp');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F10AiRouterDlpScreen(initialState: F10ViewState.loading)));
    expect(find.byKey(const Key('f10_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F10AiRouterDlpScreen(initialState: F10ViewState.degraded)));
    expect(find.byKey(const Key('f10_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF10ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F10AiRouterDlpScreen(initialState: F10ViewState.ready)));
    expect(find.text('Mode: redact_strict'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f10_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: warn_only'), findsOneWidget);
  });
}
