// Part of #2 (R28-F19), Refs #18
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f19_onboarding/f19_onboarding_screen.dart';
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
    return {'templates': const []};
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

  test('registers R28-F19 feature with expected slug and endpoint', () {
    registerF19OnboardingFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(f19OnboardingSlug);
    expect(entry, isNotNull);
    expect(entry!.featureId, equals('R28-F19'));
    expect(entry.endpoint, equals('/api/v2/vipro_vpn/zero-friction-importer-interactive-templates'));
  });

  testWidgets('renders templates in ready state and applies template', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'templates': [
          {
            'id': 'tpl-stream',
            'name': 'Ultra-Low Streaming',
            'category': 'streaming',
            'description': 'Optimized routing profile',
          },
        ],
      },
      onPost: (_, __, ___) async => {'message': 'Template applied.'},
    );

    await tester.pumpWidget(MaterialApp(home: F19OnboardingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.text('Ultra-Low Streaming'), findsOneWidget);
    await tester.tap(find.byKey(const Key('f19_apply_tpl-stream')));
    await tester.pumpAndSettle();

    expect(client.postBodies, hasLength(1));
    expect(client.postBodies.first['template_id'], equals('tpl-stream'));
    expect(find.byKey(const Key('f19_status_banner')), findsOneWidget);
  });

  testWidgets('renders empty state when no templates exist', (tester) async {
    final client = _FakeViproProdClient(onGet: (_) async => {'templates': const []});

    await tester.pumpWidget(MaterialApp(home: F19OnboardingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f19_empty_text')), findsOneWidget);
  });

  testWidgets('renders degraded banner when response is degraded', (tester) async {
    final client = _FakeViproProdClient(
      onGet: (_) async => {
        'degraded': true,
        'reason': 'Using cached starter templates.',
        'templates': [
          {'id': 'tpl-1', 'name': 'Fallback Starter', 'category': 'privacy'},
        ],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F19OnboardingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f19_degraded_banner')), findsOneWidget);
    expect(find.text('Using cached starter templates.'), findsOneWidget);
  });

  testWidgets('renders error state and retries successfully', (tester) async {
    var attempts = 0;
    final client = _FakeViproProdClient(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('network timeout');
        return {
          'templates': [
            {'id': 'tpl-retry', 'name': 'Recovered Template', 'category': 'gaming'},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F19OnboardingScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f19_retry_button')), findsOneWidget);
    await tester.tap(find.byKey(const Key('f19_retry_button')));
    await tester.pumpAndSettle();

    expect(find.text('Recovered Template'), findsOneWidget);
  });
}
