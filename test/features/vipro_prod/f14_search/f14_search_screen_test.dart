import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f14_search/f14_search_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF14Client extends ViproProdClient {
  _FakeF14Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    if (path.endsWith('/query')) {
      return <String, dynamic>{
        'elapsed_ms': 4.2,
        'degraded': false,
        'hits': <Map<String, dynamic>>[
          <String, dynamic>{
            'doc_id': 'node-fra-01',
            'title': 'Frankfurt WireGuard Exit',
            'bm25_score': 2.15,
            'vector_score': 0.94,
            'rrf_score': 0.0328,
          },
        ],
      };
    }
    return <String, dynamic>{'doc_id': body['doc_id'], 'version': 1};
  }
}

void main() {
  testWidgets('F14 registers in ViproProdFeatureRegistry and renders hybrid search hits', (WidgetTester tester) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF14SearchFeature();
    expect(ViproProdFeatureRegistry.findBySlug('r24-hybrid-lexical-vector-search-adapter'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F14HybridSearchScreen(client: _FakeF14Client())));
    expect(find.text('No hybrid search results yet.'), findsOneWidget);

    await tester.enterText(find.byKey(const Key('f14_query_input')), 'wireguard frankfurt');
    await tester.tap(find.byKey(const Key('f14_search_button')));
    await tester.pumpAndSettle();

    expect(find.text('Frankfurt WireGuard Exit'), findsOneWidget);
    expect(find.textContaining('SLA < 45ms P95'), findsOneWidget);
  });
}
