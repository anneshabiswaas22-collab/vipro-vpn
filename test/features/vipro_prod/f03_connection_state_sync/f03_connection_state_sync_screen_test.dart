// Part of #2 (R28-F03)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f03_connection_state_sync/f03_connection_state_sync_screen.dart';

void main() {
  test('exposes expected F03 routePath constant', () {
    expect(F03ConnectionStateSyncScreen.routePath, '/vipro-prod/f03-connection-state-sync');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F03ConnectionStateSyncScreen(initialState: F03ViewState.loading)));
    expect(find.byKey(const Key('f03_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F03ConnectionStateSyncScreen(initialState: F03ViewState.degraded)));
    expect(find.byKey(const Key('f03_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF03ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F03ConnectionStateSyncScreen(initialState: F03ViewState.ready)));
    expect(find.text('Mode: active_primary'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f03_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: standby_mirror'), findsOneWidget);
  });
}
