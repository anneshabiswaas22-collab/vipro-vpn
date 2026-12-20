// Part of #2 (R28-F27), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f27_sso_scim/f27_sso_scim_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF27Client extends ViproProdClient {
  _FakeF27Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'verified'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F27 feature under expected slug', () {
    registerF27SsoScimFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF27SsoScimSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF27SsoScimSlug);
  });

  testWidgets('shows loading indicator then empty state when no audit events exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF27Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F27SsoScimScreen(client: client)));
    expect(find.byKey(const Key('f27_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f27_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF27Client(
      onGet: (_) async => {
        'error_code': kF27ProviderUnavailableCode,
        'message': 'SCIM directory degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F27SsoScimScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f27_degraded_banner')), findsOneWidget);
    expect(find.textContaining('SCIM directory degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF27Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('idp metadata timeout');
        return {
          'items': [
            {
              'id': 'ev1',
              'action': 'scim.user_provisioned',
              'actor': 'okta-prod',
              'protocol': 'saml',
              'status': 'verified',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F27SsoScimScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f27_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f27_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('scim.user_provisioned'), findsOneWidget);
  });

  testWidgets('submits SSO and SCIM configuration with idempotency key', (tester) async {
    final client = _FakeF27Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F27SsoScimScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f27_issuer_input')), 'https://sso.example.com/saml');
    await tester.enterText(find.byKey(const Key('f27_entity_id_input')), 'vipro-sp-01');
    await tester.enterText(find.byKey(const Key('f27_scim_url_input')), 'https://scim.example.com/v2');
    await tester.tap(find.byKey(const Key('f27_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['issuer_url'], 'https://sso.example.com/saml');
    expect(client.lastPostBody?['entity_id'], 'vipro-sp-01');
    expect(client.lastPostBody?['immutable_hash_chain'], isTrue);
    expect(find.text('provider.configured'), findsOneWidget);
  });
}
