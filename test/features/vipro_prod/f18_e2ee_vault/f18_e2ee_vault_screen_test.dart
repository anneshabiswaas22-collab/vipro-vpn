import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f18_e2ee_vault/f18_e2ee_vault_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF18Client extends ViproProdClient {
  _FakeF18Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    if (path.endsWith('/rebac/check')) {
      return <String, dynamic>{'allowed': true, 'elapsed_ms': 1.2, 'degraded': false};
    }
    return <String, dynamic>{'vault_id': body['vault_id'], 'version': 1};
  }
}

void main() {
  testWidgets('F18 registers in ViproProdFeatureRegistry, encrypts secret, and checks ReBAC', (
    WidgetTester tester,
  ) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF18E2eeVaultFeature();
    expect(ViproProdFeatureRegistry.findBySlug('r08-zero-knowledge-e2ee-sensitive-vault-mode'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F18E2eeVaultScreen(client: _FakeF18Client())));
    await tester.enterText(find.byKey(const Key('f18_secret_input')), 'secret-wg-key');
    await tester.tap(find.byKey(const Key('f18_store_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Encrypted wg-key-01'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f18_check_rebac_button')));
    await tester.pumpAndSettle();
    expect(find.text('Zanzibar ReBAC Decision: ALLOWED'), findsOneWidget);
  });
}
