import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f13_cloudevents/f13_cloudevents_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _StubF13Client extends ViproProdClient {
  _StubF13Client(this.response) : super(baseUrl: 'https://localhost', bearerToken: 'stub-token');

  final Map<String, dynamic> response;

  @override
  Future<Map<String, dynamic>> getJson(String path, {Map<String, dynamic>? query}) async => response;
}

void main() {
  tearDown(ViproProdFeatureRegistry.clearForTest);

  testWidgets('F13CloudEventsScreen registers and renders outbox entries', (tester) async {
    final client = _StubF13Client(<String, dynamic>{
      'items': <Map<String, dynamic>>[
        <String, dynamic>{
          'id': 'ce-1',
          'status': 'dispatched',
          'target_url': 'https://workflows.example.com/hook',
          'attempts': 1,
        },
      ],
    });
    registerF13CloudEventsFeature(client);
    expect(ViproProdFeatureRegistry.findBySlug(F13CloudEventsScreen.slug)?.featureId, equals('R28-F13'));

    await tester.pumpWidget(MaterialApp(home: F13CloudEventsScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.textContaining('ce-1'), findsOneWidget);
  });
}
