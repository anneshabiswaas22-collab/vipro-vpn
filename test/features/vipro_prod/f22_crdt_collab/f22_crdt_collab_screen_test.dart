import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f22_crdt_collab/f22_crdt_collab_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF22Client extends ViproProdClient {
  _FakeF22Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    return <String, dynamic>{'degraded': false, 'elapsed_ms': 3.5};
  }
}

void main() {
  testWidgets('F22 registers in ViproProdFeatureRegistry and applies CRDT delta', (WidgetTester tester) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF22CrdtCollabFeature();
    expect(ViproProdFeatureRegistry.findBySlug('r11-crdt-multiplayer-co-editing-presence'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F22CrdtCollabScreen(client: _FakeF22Client())));
    await tester.tap(find.byKey(const Key('f22_sync_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Merged CRDT delta'), findsOneWidget);
  });
}
