// Part of #2 (R28-F20), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f20_billing/f20_billing_screen.dart';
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
    return {'invoices': const []};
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

  test('registers R28-F20 feature with expected slug and endpoint', () {
    registerF20BillingFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(f20BillingSlug);
    expect(entry, isNotNull);
    expect(entry!.featureId, equals('R28-F20'));
    expect(entry.endpoint, equals('/api/v2/vipro_vpn/stripe-usage-metering-self-serve-billing'));
  });

  testWidgets('renders usage summary, invoices, and updates plan', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'plan': 'pro',
        'usage_gb': 42.5,
        'quota_gb': 100.0,
        'invoices': [
          {'id': 'inv_001', 'amount': r'$12.00', 'status': 'paid'},
        ],
      },
      onPost: (_, __, ___) async => {'message': 'Plan updated.'},
    );

    await tester.pumpWidget(MaterialApp(home: F20BillingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.text('42.5 GB / 100.0 GB'), findsOneWidget);
    expect(find.text('Invoice inv_001'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f20_update_plan_button')));
    await tester.pumpAndSettle();

    expect(client.postBodies, hasLength(1));
    expect(client.postBodies.first['action'], equals('change_plan'));
    expect(find.byKey(const Key('f20_status_banner')), findsOneWidget);
  });

  testWidgets('renders OWN14_PROVIDER_UNAVAILABLE degraded banner', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'error_code': 'OWN14_PROVIDER_UNAVAILABLE',
        'degraded': true,
        'plan': 'pro',
        'usage_gb': 10.0,
        'quota_gb': 50.0,
      },
    );

    await tester.pumpWidget(MaterialApp(home: F20BillingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f20_degraded_banner')), findsOneWidget);
    expect(find.textContaining('OWN14_PROVIDER_UNAVAILABLE'), findsOneWidget);
  });

  testWidgets('renders empty state when no billing payload is returned', (tester) async {
    final client = _FakeViproProdClient(onGet: (_) async => {'invoices': const []});

    await tester.pumpWidget(MaterialApp(home: F20BillingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f20_empty_text')), findsOneWidget);
  });

  testWidgets('renders error state and retries', (tester) async {
    var calls = 0;
    final client = _FakeViproProdClient(
      onGet: (_) async {
        calls += 1;
        if (calls == 1) throw Exception('service unavailable');
        return {'plan': 'team', 'usage_gb': 5.0, 'quota_gb': 500.0, 'invoices': const []};
      },
    );

    await tester.pumpWidget(MaterialApp(home: F20BillingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f20_retry_button')), findsOneWidget);
    await tester.tap(find.byKey(const Key('f20_retry_button')));
    await tester.pumpAndSettle();

    expect(find.text('5.0 GB / 500.0 GB'), findsOneWidget);
  });
}
