// Part of #2 (R28-F30), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f30_neural_ocr/f30_neural_ocr_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF30Client extends ViproProdClient {
  _FakeF30Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'indexed'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F30 feature under expected slug', () {
    registerF30NeuralOcrFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF30NeuralOcrSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF30NeuralOcrSlug);
  });

  testWidgets('shows loading indicator then empty state when no ingestions exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF30Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F30NeuralOcrScreen(client: client)));
    expect(find.byKey(const Key('f30_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f30_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF30Client(
      onGet: (_) async => {'error_code': kF30ProviderUnavailableCode, 'message': 'OCR engine degraded', 'items': []},
    );

    await tester.pumpWidget(MaterialApp(home: F30NeuralOcrScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f30_degraded_banner')), findsOneWidget);
    expect(find.textContaining('OCR engine degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF30Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('ocr queue timeout');
        return {
          'items': [
            {'id': 'a1', 'filename': 'audit-scan.pdf', 'pipeline': 'neural_ocr', 'status': 'indexed'},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F30NeuralOcrScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f30_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f30_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('audit-scan.pdf'), findsOneWidget);
  });

  testWidgets('submits attachment OCR ingestion with idempotency key', (tester) async {
    final client = _FakeF30Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F30NeuralOcrScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f30_filename_input')), 'invoice-2026.png');
    await tester.enterText(find.byKey(const Key('f30_source_ref_input')), 'sha256:abc123');
    await tester.tap(find.byKey(const Key('f30_ingest_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['filename'], 'invoice-2026.png');
    expect(client.lastPostBody?['source_ref'], 'sha256:abc123');
    expect(client.lastPostBody?['extract_tables'], isTrue);
    expect(find.text('invoice-2026.png'), findsOneWidget);
  });
}
