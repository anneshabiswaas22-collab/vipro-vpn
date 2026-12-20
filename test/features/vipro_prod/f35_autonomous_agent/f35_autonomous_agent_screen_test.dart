// Part of #2 (R28-F35), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f35_autonomous_agent/f35_autonomous_agent_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF35Client extends ViproProdClient {
  _FakeF35Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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

  test('registers F35 feature under expected slug', () {
    registerF35AutonomousAgentFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF35AutonomousAgentSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF35AutonomousAgentSlug);
  });

  testWidgets('shows loading indicator then empty state when no policies exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF35Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F35AutonomousAgentScreen(client: client)));
    expect(find.byKey(const Key('f35_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f35_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF35Client(
      onGet: (_) async => {
        'error_code': kF35ProviderUnavailableCode,
        'message': 'Autonomous optimizer degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F35AutonomousAgentScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f35_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Autonomous optimizer degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF35Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('policy engine timeout');
        return {
          'items': [
            {
              'id': 'ag1',
              'policy_name': 'route-latency-optimizer',
              'target_metric': 'p95_handshake_ms',
              'status': 'active',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F35AutonomousAgentScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f35_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f35_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('route-latency-optimizer'), findsOneWidget);
  });

  testWidgets('submits autonomous agent policy with idempotency key', (tester) async {
    final client = _FakeF35Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F35AutonomousAgentScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f35_policy_name_input')), 'mtu-auto-tuner');
    await tester.enterText(find.byKey(const Key('f35_target_metric_input')), 'packet_loss_pct');
    await tester.enterText(find.byKey(const Key('f35_guardrail_input')), '0.985');
    await tester.tap(find.byKey(const Key('f35_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['policy_name'], 'mtu-auto-tuner');
    expect(client.lastPostBody?['target_metric'], 'packet_loss_pct');
    expect(client.lastPostBody?['auto_rollback'], isTrue);
    expect(find.text('mtu-auto-tuner'), findsOneWidget);
  });
}
