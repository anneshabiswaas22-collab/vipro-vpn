// Part of #2 (R28-F28), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f28_lightrag_graph/f28_lightrag_graph_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF28Client extends ViproProdClient {
  _FakeF28Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'enriched'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F28 feature under expected slug', () {
    registerF28LightRagGraphFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF28LightRagSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF28LightRagSlug);
  });

  testWidgets('shows loading indicator then empty state when no subgraphs exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF28Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F28LightRagGraphScreen(client: client)));
    expect(find.byKey(const Key('f28_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f28_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF28Client(
      onGet: (_) async => {'error_code': kF28ProviderUnavailableCode, 'message': 'Graph store degraded', 'items': []},
    );

    await tester.pumpWidget(MaterialApp(home: F28LightRagGraphScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f28_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Graph store degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF28Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('lightrag index timeout');
        return {
          'items': [
            {
              'id': 'g1',
              'query': 'Trace egress ACL rules',
              'seed_entity': 'node-eu-1',
              'mode': 'hybrid',
              'hops': 2,
              'status': 'enriched',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F28LightRagGraphScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f28_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f28_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('Trace egress ACL rules'), findsOneWidget);
  });

  testWidgets('runs multi-hop enrichment with idempotency key', (tester) async {
    final client = _FakeF28Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F28LightRagGraphScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f28_query_input')), 'Map failover dependencies');
    await tester.enterText(find.byKey(const Key('f28_seed_entity_input')), 'gw-ap-south');
    await tester.tap(find.byKey(const Key('f28_enrich_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['query'], 'Map failover dependencies');
    expect(client.lastPostBody?['seed_entity'], 'gw-ap-south');
    expect(client.lastPostBody?['max_hops'], 2);
    expect(find.text('Map failover dependencies'), findsOneWidget);
  });
}
