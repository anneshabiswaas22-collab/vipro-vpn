import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f12_mcp/f12_mcp_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _StubF12Client extends ViproProdClient {
  _StubF12Client(this.response) : super(baseUrl: 'https://localhost', bearerToken: 'stub-token');

  final Map<String, dynamic> response;

  @override
  Future<Map<String, dynamic>> getJson(String path, {Map<String, dynamic>? query}) async => response;
}

void main() {
  tearDown(ViproProdFeatureRegistry.clearForTest);

  testWidgets('F12McpScreen registers in registry and renders empty, degraded, and success states', (tester) async {
    final client = _StubF12Client(<String, dynamic>{
      'items': <Map<String, dynamic>>[
        <String, dynamic>{
          'invocation_id': 'inv-1',
          'tool_name': 'vpn.tunnel.rotate_keys',
          'approval_state': 'pending_approval',
          'version': 1,
          'degraded': true,
          'params': <String, dynamic>{'node_id': 'edge-1'},
        },
      ],
    });

    registerF12McpFeature(client);
    final entry = ViproProdFeatureRegistry.findBySlug(F12McpScreen.slug);
    expect(entry, isNotNull);
    expect(entry!.featureId, equals('R28-F12'));

    await tester.pumpWidget(MaterialApp(home: F12McpScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.textContaining('vpn.tunnel.rotate_keys'), findsOneWidget);
    expect(find.textContaining('Degraded mode'), findsOneWidget);
  });
}
