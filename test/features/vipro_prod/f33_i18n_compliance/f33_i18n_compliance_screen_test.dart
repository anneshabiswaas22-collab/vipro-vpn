// Part of #2 (R28-F33), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f33_i18n_compliance/f33_i18n_compliance_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF33Client extends ViproProdClient {
  _FakeF33Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'compliant'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F33 feature under expected slug', () {
    registerF33I18nComplianceFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF33I18nComplianceSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF33I18nComplianceSlug);
  });

  testWidgets('shows loading indicator then empty state when no packs exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF33Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F33I18nComplianceScreen(client: client)));
    expect(find.byKey(const Key('f33_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f33_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF33Client(
      onGet: (_) async => {
        'error_code': kF33ProviderUnavailableCode,
        'message': 'Localization catalog degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F33I18nComplianceScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f33_degraded_banner')), findsOneWidget);
    expect(find.textContaining('Localization catalog degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF33Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('locale bundle timeout');
        return {
          'items': [
            {'id': 'pk1', 'locale_code': 'ar-AE', 'region': 'me_rtl', 'status': 'compliant'},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F33I18nComplianceScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f33_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f33_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('ar-AE'), findsOneWidget);
  });

  testWidgets('submits regional compliance pack with idempotency key', (tester) async {
    final client = _FakeF33Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F33I18nComplianceScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f33_locale_input')), 'de-DE');
    await tester.enterText(find.byKey(const Key('f33_compliance_profile_input')), 'gdpr-strict-v2');
    await tester.enterText(find.byKey(const Key('f33_fallback_locale_input')), 'en-GB');
    await tester.tap(find.byKey(const Key('f33_save_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['locale_code'], 'de-DE');
    expect(client.lastPostBody?['compliance_profile'], 'gdpr-strict-v2');
    expect(client.lastPostBody?['fallback_locale'], 'en-GB');
    expect(find.text('de-DE'), findsOneWidget);
  });
}
