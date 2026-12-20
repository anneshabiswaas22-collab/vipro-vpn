// Part of #2 (R28-F25), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f25_feature_flags/f25_feature_flags_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF25Client extends ViproProdClient {
  _FakeF25Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'active'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F25 feature under expected slug', () {
    registerF25FeatureFlagsFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF25FeatureFlagsSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF25FeatureFlagsSlug);
  });

  testWidgets('shows loading indicator while fetching flags', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF25Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F25FeatureFlagsScreen(client: client)));
    expect(find.byKey(const Key('f25_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f25_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN14_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF25Client(
      onGet: (_) async => {
        'error_code': kF25ProviderUnavailableCode,
        'message': 'Flag SDK fallback active',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F25FeatureFlagsScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f25_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Flag SDK fallback active'), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF25Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('service unavailable');
        return {
          'items': [
            {'key': 'smart_routing_v2', 'environment': 'canary', 'rollout_percent': 15, 'enabled': true},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F25FeatureFlagsScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f25_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f25_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('smart_routing_v2'), findsOneWidget);
  });

  testWidgets('submits rollout update with idempotency key', (tester) async {
    final client = _FakeF25Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F25FeatureFlagsScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f25_flag_key_input')), 'kill_switch_v3');
    await tester.tap(find.byKey(const Key('f25_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['key'], 'kill_switch_v3');
    expect(find.text('kill_switch_v3'), findsOneWidget);
  });
}
