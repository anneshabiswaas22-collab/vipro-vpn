import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f16_sdk/f16_sdk_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _StubF16Client extends ViproProdClient {
  _StubF16Client(this.response) : super(baseUrl: 'https://localhost', bearerToken: 'stub-token');

  final Map<String, dynamic> response;

  @override
  Future<Map<String, dynamic>> getJson(String path, {Map<String, dynamic>? query}) async => response;
}

void main() {
  tearDown(ViproProdFeatureRegistry.clearForTest);

  testWidgets('F16SdkScreen registers in registry and displays signed grants', (tester) async {
    final client = _StubF16Client(<String, dynamic>{
      'contract_sha256': 'abc123digest',
      'items': <Map<String, dynamic>>[
        <String, dynamic>{
          'grant_id': 'grt-1',
          'label': 'prod-agent',
          'key_prefix': 'vipro_sdk_v1_abcd',
          'sdk_version': '1.0.0',
          'contract_sha256': 'abc123digest',
          'scopes': <String>['vpn:read', 'sdk:download'],
          'version': 1,
        },
      ],
    });

    registerF16SdkFeature(client);
    expect(ViproProdFeatureRegistry.findBySlug(F16SdkScreen.slug)?.featureId, equals('R28-F16'));

    await tester.pumpWidget(MaterialApp(home: F16SdkScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.textContaining('prod-agent'), findsOneWidget);
    expect(find.textContaining('Ed25519 Signed'), findsOneWidget);
  });
}
