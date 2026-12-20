// Part of #2 (R28-F31), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f31_sovereign_deploy/f31_sovereign_deploy_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF31Client extends ViproProdClient {
  _FakeF31Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'signed'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F31 feature under expected slug', () {
    registerF31SovereignDeployFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF31SovereignDeploySlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF31SovereignDeploySlug);
  });

  testWidgets('shows loading indicator then empty state when no bundles exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF31Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F31SovereignDeployScreen(client: client)));
    expect(find.byKey(const Key('f31_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f31_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF31Client(
      onGet: (_) async => {
        'error_code': kF31ProviderUnavailableCode,
        'message': 'Artifact registry degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F31SovereignDeployScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f31_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Artifact registry degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF31Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('registry mirror timeout');
        return {
          'items': [
            {
              'id': 'b1',
              'release_tag': 'v2.8.0-airgap',
              'format': 'helm_oci',
              'registry_mirror': 'registry.internal:5000',
              'status': 'signed',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F31SovereignDeployScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f31_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f31_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('v2.8.0-airgap'), findsOneWidget);
  });

  testWidgets('builds sovereign air-gap bundle with idempotency key', (tester) async {
    final client = _FakeF31Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F31SovereignDeployScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f31_registry_input')), 'mirror.corp.local:5000');
    await tester.enterText(find.byKey(const Key('f31_release_tag_input')), 'v2.8.1-sovereign');
    await tester.tap(find.byKey(const Key('f31_build_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['registry_mirror'], 'mirror.corp.local:5000');
    expect(client.lastPostBody?['release_tag'], 'v2.8.1-sovereign');
    expect(client.lastPostBody?['include_sbom_signature'], isTrue);
    expect(find.text('v2.8.1-sovereign'), findsOneWidget);
  });
}
