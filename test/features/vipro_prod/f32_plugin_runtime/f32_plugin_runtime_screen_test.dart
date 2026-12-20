// Part of #2 (R28-F32), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f32_plugin_runtime/f32_plugin_runtime_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF32Client extends ViproProdClient {
  _FakeF32Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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

  test('registers F32 feature under expected slug', () {
    registerF32PluginRuntimeFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF32PluginRuntimeSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF32PluginRuntimeSlug);
  });

  testWidgets('shows loading indicator then empty state when no plugin hooks exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF32Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F32PluginRuntimeScreen(client: client)));
    expect(find.byKey(const Key('f32_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f32_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF32Client(
      onGet: (_) async => {
        'error_code': kF32ProviderUnavailableCode,
        'message': 'Plugin sandbox runtime degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F32PluginRuntimeScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f32_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Plugin sandbox runtime degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF32Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('wasm registry timeout');
        return {
          'items': [
            {'id': 'hk1', 'plugin_name': 'dns-threat-guard', 'trigger': 'on_connect', 'status': 'active'},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F32PluginRuntimeScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f32_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f32_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('dns-threat-guard'), findsOneWidget);
  });

  testWidgets('submits plugin hook registration with idempotency key', (tester) async {
    final client = _FakeF32Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F32PluginRuntimeScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f32_plugin_name_input')), 'geo-blocker-hook');
    await tester.enterText(
      find.byKey(const Key('f32_entrypoint_input')),
      'https://plugins.example.com/geo-blocker.wasm',
    );
    await tester.enterText(find.byKey(const Key('f32_memory_limit_input')), '128');
    await tester.tap(find.byKey(const Key('f32_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['plugin_name'], 'geo-blocker-hook');
    expect(client.lastPostBody?['entrypoint'], 'https://plugins.example.com/geo-blocker.wasm');
    expect(client.lastPostBody?['strict_sandbox'], isTrue);
    expect(find.text('geo-blocker-hook'), findsOneWidget);
  });
}
