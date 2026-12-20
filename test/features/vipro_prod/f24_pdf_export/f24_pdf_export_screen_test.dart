// Part of #2 (R28-F24), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f24_pdf_export/f24_pdf_export_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF24Client extends ViproProdClient {
  _FakeF24Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

  final Future<Map<String, dynamic>> Function(String path)? onGet;
  final Future<Map<String, dynamic>> Function(String path, Map<String, dynamic> body, String? idempotencyKey)? onPost;

  String? lastIdempotencyKey;
  Map<String, dynamic>? lastPostBody;

  @override
  Future<Map<String, dynamic>> getJson(String path) async {
    return onGet != null ? onGet!(path) : {'items': []};
  }

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    lastPostBody = body;
    lastIdempotencyKey = idempotencyKey;
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'ready', 'checksum': 'sha256:abc'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F24 feature under expected slug', () {
    registerF24PdfExportFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF24PdfExportSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF24PdfExportSlug);
  });

  testWidgets('shows loading indicator while fetching reports', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF24Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F24PdfExportScreen(client: client)));
    expect(find.byKey(const Key('f24_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f24_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN01_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF24Client(
      onGet: (_) async => {'error_code': kF24ProviderUnavailableCode, 'message': 'Renderer offline', 'items': []},
    );

    await tester.pumpWidget(MaterialApp(home: F24PdfExportScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f24_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Renderer offline'), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF24Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('network timeout');
        return {
          'items': [
            {
              'id': 'r1',
              'title': 'Compliance Pack',
              'brand_profile': 'audit',
              'status': 'ready',
              'checksum': 'sha256:1234',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F24PdfExportScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f24_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f24_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('Compliance Pack'), findsOneWidget);
  });

  testWidgets('submits new report export with idempotency key', (tester) async {
    final client = _FakeF24Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F24PdfExportScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f24_title_input')), 'Annual SLA Report');
    await tester.tap(find.byKey(const Key('f24_export_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['title'], 'Annual SLA Report');
    expect(find.text('Annual SLA Report'), findsOneWidget);
  });
}
