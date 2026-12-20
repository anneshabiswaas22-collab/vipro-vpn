// Part of #2 (R28-F34), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f34_offline_pwa/f34_offline_pwa_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF34Client extends ViproProdClient {
  _FakeF34Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'synced'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F34 feature under expected slug', () {
    registerF34OfflinePwaFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF34OfflinePwaSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF34OfflinePwaSlug);
  });

  testWidgets('shows loading indicator then empty state when no subscriptions exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF34Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F34OfflinePwaScreen(client: client)));
    expect(find.byKey(const Key('f34_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f34_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF34Client(
      onGet: (_) async => {
        'error_code': kF34ProviderUnavailableCode,
        'message': 'Web push relay degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F34OfflinePwaScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f34_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Web push relay degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF34Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('service worker fetch timeout');
        return {
          'items': [
            {
              'id': 'sw1',
              'alert_channel': 'vpn-outage-alerts',
              'cache_strategy': 'stale_while_revalidate',
              'status': 'synced',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F34OfflinePwaScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f34_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f34_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('vpn-outage-alerts'), findsOneWidget);
  });

  testWidgets('submits PWA push alert configuration with idempotency key', (tester) async {
    final client = _FakeF34Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F34OfflinePwaScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f34_alert_channel_input')), 'latency-spikes');
    await tester.enterText(find.byKey(const Key('f34_push_endpoint_input')), 'https://push.example.com/v1/latency');
    await tester.enterText(find.byKey(const Key('f34_sync_interval_input')), '120');
    await tester.tap(find.byKey(const Key('f34_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['alert_channel'], 'latency-spikes');
    expect(client.lastPostBody?['push_endpoint'], 'https://push.example.com/v1/latency');
    expect(client.lastPostBody?['background_sync'], isTrue);
    expect(find.text('latency-spikes'), findsOneWidget);
  });
}
