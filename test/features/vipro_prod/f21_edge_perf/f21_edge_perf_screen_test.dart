// Part of #2 (R28-F21), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f21_edge_perf/f21_edge_perf_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeViproProdClient extends ViproProdClient {
  _FakeViproProdClient({this.onGet, this.onPost}) : super(baseUrl: 'http://127.0.0.1:0');

  Future<Map<String, dynamic>> Function(String path)? onGet;
  Future<Map<String, dynamic>> Function(String path, Map<String, dynamic> body, String? key)? onPost;
  final List<Map<String, dynamic>> postBodies = [];

  @override
  Future<Map<String, dynamic>> getJson(String path) async {
    if (onGet != null) return onGet!(path);
    return {'nodes': const []};
  }

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    postBodies.add(body);
    if (onPost != null) return onPost!(path, body, idempotencyKey);
    return {'message': 'ok'};
  }
}

void main() {
  setUp(() {
    ViproProdFeatureRegistry.clearForTest();
  });

  test('registers R28-F21 feature with expected slug and endpoint', () {
    registerF21EdgePerfFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(f21EdgePerfSlug);
    expect(entry, isNotNull);
    expect(entry!.featureId, equals('R28-F21'));
    expect(entry.endpoint, equals('/api/v2/vipro_vpn/edge-caching-streaming-latency-optimization'));
  });

  testWidgets('renders edge metrics and triggers cache purge', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'cache_hit_ratio': 0.925,
        'p50_ms': 18,
        'p95_ms': 44,
        'low_latency_mode': true,
        'nodes': [
          {'region': 'bom-in-1', 'latency_ms': 19, 'status': 'healthy'},
        ],
      },
      onPost: (_, __, ___) async => {'message': 'Edge cache purged.'},
    );

    await tester.pumpWidget(MaterialApp(home: F21EdgePerfScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.text('92.5%'), findsOneWidget);
    expect(find.text('18 ms'), findsOneWidget);
    expect(find.text('bom-in-1'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f21_purge_cache_button')));
    await tester.pumpAndSettle();

    expect(client.postBodies, hasLength(1));
    expect(client.postBodies.first['action'], equals('purge_cache'));
    expect(find.byKey(const Key('f21_status_banner')), findsOneWidget);
  });

  testWidgets('renders degraded banner when telemetry is delayed', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'degraded': true,
        'reason': 'Edge telemetry stale by 5m.',
        'cache_hit_ratio': 0.8,
        'p50_ms': 25,
        'p95_ms': 60,
      },
    );

    await tester.pumpWidget(MaterialApp(home: F21EdgePerfScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f21_degraded_banner')), findsOneWidget);
    expect(find.text('Edge telemetry stale by 5m.'), findsOneWidget);
  });

  testWidgets('renders empty state when no metrics exist', (tester) async {
    final client = _FakeViproProdClient(onGet: (_) async => {'nodes': const []});

    await tester.pumpWidget(MaterialApp(home: F21EdgePerfScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f21_empty_text')), findsOneWidget);
  });

  testWidgets('renders error state and retries', (tester) async {
    var calls = 0;
    final client = _FakeViproProdClient(
      onGet: (_) async {
        calls += 1;
        if (calls == 1) throw Exception('edge timeout');
        return {'cache_hit_ratio': 0.9, 'p50_ms': 12, 'p95_ms': 30, 'nodes': const []};
      },
    );

    await tester.pumpWidget(MaterialApp(home: F21EdgePerfScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f21_retry_button')), findsOneWidget);
    await tester.tap(find.byKey(const Key('f21_retry_button')));
    await tester.pumpAndSettle();

    expect(find.text('90.0%'), findsOneWidget);
  });
}
