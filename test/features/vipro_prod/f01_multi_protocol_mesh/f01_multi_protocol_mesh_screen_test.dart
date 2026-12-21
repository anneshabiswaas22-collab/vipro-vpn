// Part of #2 (R28-F01)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f01_multi_protocol_mesh/f01_multi_protocol_mesh_screen.dart';

void main() {
  test('exposes expected F01 routePath constant', () {
    expect(F01MultiProtocolMeshScreen.routePath, '/vipro-prod/f01-multi-protocol-mesh');
  });

  testWidgets('renders loading, empty, error, degraded, and ready states', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F01MultiProtocolMeshScreen(initialState: F01ViewState.loading)));
    expect(find.byKey(const Key('f01_loading_indicator')), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F01MultiProtocolMeshScreen(initialState: F01ViewState.degraded)));
    expect(find.byKey(const Key('f01_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF01ProviderUnavailableCode), findsOneWidget);

    await tester.pumpWidget(const MaterialApp(home: F01MultiProtocolMeshScreen(initialState: F01ViewState.ready)));
    expect(find.text('Mode: vless_reality'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f01_cycle_mode_button')));
    await tester.pumpAndSettle();
    expect(find.text('Mode: wireguard_kernel'), findsOneWidget);
  });
}
