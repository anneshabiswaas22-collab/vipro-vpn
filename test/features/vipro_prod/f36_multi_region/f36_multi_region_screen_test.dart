// Part of #2 (R28-F36), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f36_multi_region/f36_multi_region_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF36Client extends ViproProdClient {
  _FakeF36Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'replicated'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F36 feature under expected slug', () {
    registerF36MultiRegionFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF36MultiRegionSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF36MultiRegionSlug);
  });

  testWidgets('shows loading indicator then empty state when no replication links exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF36Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F36MultiRegionScreen(client: client)));
    expect(find.byKey(const Key('f36_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f36_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF36Client(
      onGet: (_) async => {
        'error_code': kF36ProviderUnavailableCode,
        'message': 'Geo-replication mesh degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F36MultiRegionScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f36_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Geo-replication mesh degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF36Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('mesh coordinator timeout');
        return {
          'items': [
            {
              'id': 'rg1',
              'primary_region': 'eu-central-1',
              'peer_region': 'ap-south-1',
              'conflict_strategy': 'crdt_lww',
              'status': 'replicated',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F36MultiRegionScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f36_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f36_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('eu-central-1 <-> ap-south-1'), findsOneWidget);
  });

  testWidgets('submits replication link with idempotency key', (tester) async {
    final client = _FakeF36Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F36MultiRegionScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f36_primary_region_input')), 'us-east-1');
    await tester.enterText(find.byKey(const Key('f36_peer_region_input')), 'eu-west-1');
    await tester.enterText(find.byKey(const Key('f36_max_lag_input')), '150');
    await tester.tap(find.byKey(const Key('f36_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['primary_region'], 'us-east-1');
    expect(client.lastPostBody?['peer_region'], 'eu-west-1');
    expect(client.lastPostBody?['auto_failover'], isTrue);
    expect(find.text('us-east-1 <-> eu-west-1'), findsOneWidget);
  });
}
