// Part of #2 (R28-F26), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f26_email_edge/f26_email_edge_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF26Client extends ViproProdClient {
  _FakeF26Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'delivered'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F26 feature under expected slug', () {
    registerF26EmailEdgeFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF26EmailEdgeSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF26EmailEdgeSlug);
  });

  testWidgets('shows loading indicator while fetching messages', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF26Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F26EmailEdgeScreen(client: client)));
    expect(find.byKey(const Key('f26_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f26_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF26Client(
      onGet: (_) async => {'error_code': kF26ProviderUnavailableCode, 'message': 'SMTP relay degraded', 'items': []},
    );

    await tester.pumpWidget(MaterialApp(home: F26EmailEdgeScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f26_degraded_banner')), findsOneWidget);
    expect(find.textContaining('SMTP relay degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF26Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('edge gateway timeout');
        return {
          'items': [
            {
              'id': 'm1',
              'from_alias': 'support@vipro.vpn',
              'to': 'alice@example.com',
              'subject': 'Reply: Connection Help',
              'status': 'inbound_reply',
            },
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F26EmailEdgeScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f26_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f26_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('Reply: Connection Help'), findsOneWidget);
  });

  testWidgets('sends branded email with idempotency key', (tester) async {
    final client = _FakeF26Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F26EmailEdgeScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f26_recipient_input')), 'bob@example.com');
    await tester.enterText(find.byKey(const Key('f26_subject_input')), 'Key Rotation Notice');
    await tester.enterText(find.byKey(const Key('f26_body_input')), 'Please review your tunnel key.');
    await tester.tap(find.byKey(const Key('f26_send_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['to'], 'bob@example.com');
    expect(client.lastPostBody?['subject'], 'Key Rotation Notice');
    expect(find.text('Key Rotation Notice'), findsOneWidget);
  });
}
