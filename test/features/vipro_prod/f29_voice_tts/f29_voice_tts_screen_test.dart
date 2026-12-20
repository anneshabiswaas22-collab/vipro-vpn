// Part of #2 (R28-F29), Refs #18
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f29_voice_tts/f29_voice_tts_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF29Client extends ViproProdClient {
  _FakeF29Client({this.onGet, this.onPost}) : super(baseUrl: 'http://localhost');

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
    return onPost != null ? onPost!(path, body, idempotencyKey) : {'status': 'synthesized'};
  }
}

void main() {
  setUp(ViproProdFeatureRegistry.clearForTest);
  tearDown(ViproProdFeatureRegistry.clearForTest);

  test('registers F29 feature under expected slug', () {
    registerF29VoiceTtsFeature();
    final entry = ViproProdFeatureRegistry.findBySlug(kF29VoiceTtsSlug);
    expect(entry, isNotNull);
    expect(entry!.slug, kF29VoiceTtsSlug);
  });

  testWidgets('shows loading indicator then empty state when no voice jobs exist', (tester) async {
    final completer = Completer<Map<String, dynamic>>();
    final client = _FakeF29Client(onGet: (_) => completer.future);

    await tester.pumpWidget(MaterialApp(home: F29VoiceTtsScreen(client: client)));
    expect(find.byKey(const Key('f29_loading_indicator')), findsOneWidget);

    completer.complete({'items': []});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f29_empty_state')), findsOneWidget);
  });

  testWidgets('renders degraded banner on OWN18_PROVIDER_UNAVAILABLE', (tester) async {
    final client = _FakeF29Client(
      onGet: (_) async => {
        'error_code': kF29ProviderUnavailableCode,
        'message': 'TTS synthesizer degraded',
        'items': [],
      },
    );

    await tester.pumpWidget(MaterialApp(home: F29VoiceTtsScreen(client: client)));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('f29_degraded_banner')), findsOneWidget);
    expect(find.textContaining('TTS synthesizer degraded'), findsOneWidget);
  });

  testWidgets('renders error state and recovers to ready state on retry', (tester) async {
    var attempts = 0;
    final client = _FakeF29Client(
      onGet: (_) async {
        attempts += 1;
        if (attempts == 1) throw Exception('voice worker unreachable');
        return {
          'items': [
            {'id': 'v1', 'text': 'Reconnect tunnel now', 'locale': 'en-US', 'mode': 'command', 'status': 'synthesized'},
          ],
        };
      },
    );

    await tester.pumpWidget(MaterialApp(home: F29VoiceTtsScreen(client: client)));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('f29_error_state')), findsOneWidget);

    await tester.tap(find.byKey(const Key('f29_retry_button')));
    await tester.pumpAndSettle();
    expect(find.text('Reconnect tunnel now'), findsOneWidget);
  });

  testWidgets('submits TTS synthesis request with idempotency key', (tester) async {
    final client = _FakeF29Client(onGet: (_) async => {'items': []});

    await tester.pumpWidget(MaterialApp(home: F29VoiceTtsScreen(client: client)));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('f29_utterance_input')), 'Enable split tunneling');
    await tester.enterText(find.byKey(const Key('f29_voice_profile_input')), 'neural-v2');
    await tester.tap(find.byKey(const Key('f29_synthesize_button')));
    await tester.pumpAndSettle();

    expect(client.lastIdempotencyKey, isNotNull);
    expect(client.lastPostBody?['text'], 'Enable split tunneling');
    expect(client.lastPostBody?['voice_profile'], 'neural-v2');
    expect(client.lastPostBody?['command_mode'], isTrue);
    expect(find.text('Enable split tunneling'), findsOneWidget);
  });
}
