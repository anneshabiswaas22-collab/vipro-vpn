import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f23_bi_analytics/f23_bi_analytics_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF23Client extends ViproProdClient {
  _FakeF23Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    return <String, dynamic>{'embed_jwt': 'eyJhbGciOiJSUzI1NiJ9.eyJ0aWQiOiJ0MSJ9.sig', 'degraded': false};
  }
}

void main() {
  testWidgets('F23 registers in ViproProdFeatureRegistry and mints RS256 embed JWT', (WidgetTester tester) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF23BiAnalyticsFeature();
    expect(ViproProdFeatureRegistry.findBySlug('r37-embedded-analytics-executive-dashboards'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F23BiAnalyticsScreen(client: _FakeF23Client())));
    await tester.tap(find.byKey(const Key('f23_mint_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('RS256 Embed Token Ready:'), findsOneWidget);
  });
}
