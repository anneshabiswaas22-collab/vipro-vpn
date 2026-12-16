// Desktop integration smoke test. Supply a locally built tenant-access binary.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:hiddify/core/ai/import_tip.dart';
import 'package:hiddify/core/analytics/usage_meter.dart';
import 'package:hiddify/core/auth/tenant_access.dart';
import 'package:hiddify/utils/link_parsers.dart';

void check(bool condition, String failure) {
  if (!condition) throw StateError(failure);
}

Future<void> verifyMeter() async {
  var elapsed = 0;
  final sent = <Map<String, String>>[];
  final gate = Completer<void>();
  final meter = UsageMeter(
    (fields) async {
      sent.addAll(fields);
      if (sent.length == 1) {
        await gate.future;
        throw const SocketException('offline');
      }
    },
    elapsed: () => elapsed,
    batchInterval: Duration.zero,
  );
  final finish = meter.begin(UsageOperation.start);
  elapsed = 42;
  finish(UsageOutcome.cancelled);
  meter.traffic(100, 200);
  meter.traffic(130, 205);
  meter.traffic(1, 2);
  elapsed += Duration.microsecondsPerMinute;
  meter.traffic(2, 6);
  meter.traffic(5, 8);
  meter.endTraffic();
  check(
    sent.length == 1 && sent.single['duration_us'] == '42' && sent.single['outcome'] == 'cancelled',
    'Timing or serialization failed',
  );
  gate.complete();
  await Future<void>.delayed(Duration.zero);
  check(sent.length == 3 && sent[1]['bytes'] == '40' && sent[2]['bytes'] == '5', 'Traffic reset or final flush failed');
  final pending = meter.begin(UsageOperation.restart);
  meter.close();
  pending(UsageOutcome.error);
  meter.traffic(10, 20);
  meter.endTraffic();
  check(sent.length == 3, 'Sent after opt-out');
}

Future<void> main(List<String> args) async {
  await verifyMeter();
  if (args.isEmpty || args.length > 2 || (args.length == 2 && args.last != '--load')) {
    throw ArgumentError('Supply the tenant-access binary path and optionally --load');
  }
  final dir = await Directory.systemTemp.createTemp('vipro-rebac-');
  Process? server;
  HttpServer? owner;
  try {
    final result = await Process.run('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-keyout',
      'access.key',
      '-out',
      'access.crt',
    ], workingDirectory: dir.path);
    check(result.exitCode == 0, 'Ephemeral certificate generation failed');
    final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = socket.port;
    await socket.close();
    final random = Random.secure();
    final token = base64Url.encode(List.generate(32, (_) => random.nextInt(256)));
    final file = File('${dir.path}/token');
    await file.writeAsString(token);
    await Process.run('chmod', ['600', file.path]);
    final identity = SecurityContext()
      ..useCertificateChain('${dir.path}/access.crt')
      ..usePrivateKey('${dir.path}/access.key');
    owner = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, identity);
    var calls = 0;
    final credential = base64Url.encode(List.generate(32, (_) => random.nextInt(256)));
    final project = base64Url.encode(List.generate(32, (_) => random.nextInt(256)));
    final received = StringBuffer();
    const count = 120;
    var delivered = 0;
    final complete = Completer<void>();
    var unavailable = false;
    owner.listen((request) async {
      if (request.uri.path == '/i/v1/traces') {
        check(
          request.method == 'POST' && request.headers.contentType?.mimeType == 'application/x-protobuf',
          'Invalid OTLP request',
        );
        check(request.headers.value(HttpHeaders.authorizationHeader) == 'Bearer $project', 'Wrong project token');
        final batch = await latin1.decoder.bind(request).join();
        for (final secret in [
          token,
          project,
          credential,
          'private.example',
          'SENSITIVE',
          'acme',
          'hiddify://',
          'https://',
          'keep_private',
        ]) {
          check(!batch.contains(secret), 'Private information leaked into OTLP');
        }
        received.write(batch);
        delivered += 'core.restart'.allMatches(batch).length;
        if (delivered >= count && !complete.isCompleted) complete.complete();
        request.response.headers.contentType = ContentType('application', 'x-protobuf');
        await request.response.close();
        return;
      }
      calls++;
      final body = await utf8.decoder.bind(request).join();
      check(request.method == 'POST' && request.uri.path == '/v1/chat/completions', 'Unexpected AI route');
      check(request.headers.value(HttpHeaders.authorizationHeader) == 'Bearer $credential', 'Wrong credential');
      for (final secret in [token, 'private.example', 'SENSITIVE', 'acme', 'hiddify://', 'https://']) {
        check(!body.contains(secret), 'Unredacted field reached the router');
      }
      final payload = jsonDecode(body) as Map<String, dynamic>;
      final messages = payload['messages'] as List<dynamic>;
      final prompt = messages.last as Map<String, dynamic>;
      check(prompt['content'] == '{"transport":"https","host_kind":"name","private_parts":"present"}', 'Wrong signals');
      if (unavailable) {
        request.response.statusCode = HttpStatus.serviceUnavailable;
        await request.response.close();
        return;
      }
      request.response.headers.contentType = ContentType.json;
      request.response.write(
        jsonEncode({
          'id': 'chatcmpl-test',
          'created': 1,
          'model': 'selected',
          'object': 'chat.completion',
          'usage': {'total_tokens': 80},
          'choices': [
            {
              'index': 0,
              'message': {'role': 'assistant', 'content': 'keep_private'},
              'finish_reason': 'stop',
            },
          ],
        }),
      );
      await request.response.close();
    });
    await File('${dir.path}/config.json').writeAsString(
      jsonEncode({
        'r07': {
          'endpoint': 'https://127.0.0.1:${owner.port}/i/v1/traces',
          'token': project,
          'microusd_per_1000_tokens': 2000,
          'cost_alert_microusd': 160,
        },
        'r38': {
          'primary': {'origin': 'https://127.0.0.1:${owner.port}', 'token': credential, 'model': 'test-policy'},
        },
        'tenant_id': 'acme',
        'port': port,
        'local': {'role': 'operator', 'token_sha256': sha256.convert(utf8.encode(token)).toString()},
      }),
    );
    final env = {
      'VIPRO_REBAC_TENANT': 'acme',
      'VIPRO_REBAC_PORT': '$port',
      'VIPRO_REBAC_TOKEN_FILE': file.path,
      'VIPRO_REBAC_CERT_FILE': '${dir.path}/access.crt',
    };
    final access = TenantAccess({...env, 'VIPRO_AI_TIPS': '1', 'VIPRO_TELEMETRY': '1'});
    check(!TenantAccess(env).telemetryAvailable && access.telemetryAvailable, 'Telemetry launch flag failed');
    check(
      TenantAccess({...env, 'VIPRO_REBAC_TENANT': 'other'}).telemetryScope != access.telemetryScope,
      'Telemetry consent reused for a different tenant',
    );
    check(!TenantAccess({}).enabled, 'Default enrollment changed');
    check(!await TenantAccess({'VIPRO_REBAC_PORT': ''}).mayViewHealth(), 'Partial enrollment accepted');
    check(await access.serviceTicket('proxy') == null, 'Granted while offline');
    server = await Process.start(args.first, [dir.path], environment: {'SSL_CERT_FILE': '${dir.path}/access.crt'});
    var ready = false;
    for (var i = 0; i < 30 && !ready; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
      ready = await access.mayViewHealth();
    }
    check(ready, 'Health read failed');
    final other = TenantAccess({...env, 'VIPRO_REBAC_TENANT': 'other'});
    check(!await other.mayViewHealth(), 'Cross-tenant read');
    check(await other.serviceTicket('proxy') == null, 'Cross-tenant ticket');
    const privateTarget = 'https://SENSITIVE:password@private.example/SENSITIVE?key=SENSITIVE#SENSITIVE';
    final link = Uri(scheme: 'hiddify', host: 'import', queryParameters: {'url': privateTarget});
    final target = LinkParser.parse(link.toString())!.url;
    final signals = ImportSignals.fromTarget(Uri.parse(target));
    check(ImportSignals.fromTarget(Uri.parse('http://[::1]/')).host == ImportHost.address, 'IPv6 host');
    check(ImportSignals.fromTarget(Uri.parse('https://xn--0zwm56d.com/')).host == ImportHost.international, 'IDN host');
    check(ImportSignals.fromTarget(null).host == ImportHost.unknown, 'Unknown host');
    final wrongTenant = TenantAccess({...env, 'VIPRO_AI_TIPS': '1', 'VIPRO_REBAC_TENANT': 'other'});
    check(await wrongTenant.importTip(signals) == null, 'Cross-tenant advice');
    check(await TenantAccess(env).importTip(signals) == null && calls == 0, 'Unexpected AI request');
    const restart = {'operation': 'core.restart', 'outcome': 'ok', 'duration_us': '1'};
    await TenantAccess(env).reportUsage([restart]);
    await TenantAccess({...env, 'VIPRO_TELEMETRY': '1', 'VIPRO_REBAC_TENANT': 'other'}).reportUsage([restart]);
    final meter = UsageMeter(access.reportUsage);
    meter.begin(UsageOperation.start)(UsageOutcome.error);
    meter.begin(UsageOperation.importPreview)(UsageOutcome.ok);
    meter.traffic(10, 20);
    meter.traffic(15, 28);
    meter.endTraffic();
    final advice = await access.importTip(signals, meter: true);
    check(advice?.tip == ImportTip.keepPrivate && advice?.local == false && calls == 1, 'R38 tip missing');
    unavailable = true;
    final fallback = await access.importTip(signals);
    check(fallback?.tip == ImportTip.keepPrivate && fallback?.local == true && calls == 5, 'Outage fallback failed');
    const tag = '東京 🇯🇵';
    final ticket = await access.serviceTicket(tag);
    check(ticket != null, 'No ticket');
    final security = SecurityContext()..setTrustedCertificates(env['VIPRO_REBAC_CERT_FILE']!);
    final client = HttpClient(context: security);
    client.findProxy = (_) => 'DIRECT';
    try {
      for (final expected in [204, 403]) {
        final request = await client.postUrl(
          Uri.https('127.0.0.1:$port', '/api/v2/vipro_vpn/r22-authzed-rebac-tenant-isolation/consume'),
        );
        request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $ticket');
        request.headers.set('X-Vipro-Tenant', 'acme');
        request.headers.set('X-Vipro-Tag-SHA256', sha256.convert(utf8.encode(tag)).toString());
        final response = await request.close();
        await response.drain<void>();
        check(response.statusCode == expected, 'Ticket scope or replay error');
      }
    } finally {
      client.close(force: true);
    }
    for (var i = 0; i < 100; i++) {
      final data = received.toString();
      if (['core.start', 'core.traffic', 'protocol.import', 'ai.import_tip'].every(data.contains)) break;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    final data = received.toString();
    for (final expected in [
      'contracts.telemetry.otel.v1',
      'com.aether.r28.r07_telemetry_error_usage_metering_hook.v1',
      'core.start',
      'core.traffic',
      'protocol.import',
      'ai.import_tip',
      'vipro.cost_anomaly',
    ]) {
      check(data.contains(expected), 'Missing telemetry field $expected');
    }
    check(!data.contains('core.restart'), 'Disabled or cross-tenant measurement reached R07');
    check('ai.import_tip'.allMatches(data).length == 1, 'AI request counted without consent');
    if (args.contains('--load')) {
      stdout.writeln('Starting load on Dart process $pid and tenant-access process ${server.pid}');
      final timer = Stopwatch()..start();
      for (var i = 0; i < count; i++) {
        final wait = Duration(milliseconds: i * 100) - timer.elapsed;
        if (!wait.isNegative) await Future<void>.delayed(wait);
        meter.begin(UsageOperation.restart)(UsageOutcome.ok);
      }
      await complete.future.timeout(const Duration(seconds: 6));
      check(delivered == count, 'Lost or duplicate spans under load');
      stdout.writeln('Delivered $count measurements in ${timer.elapsedMilliseconds} ms');
    }
    meter.close();
    access.closeTelemetry();
    await file.writeAsString('rotated');
    check(!await access.mayViewHealth(), 'Stale token accepted');
    check(await access.importTip(signals) == null && calls == 5, 'Stale token reached R38');
    stdout.writeln('Desktop tenant access, private import tips and R07 OTLP smoke test passed');
  } finally {
    server?.kill();
    await server?.exitCode;
    await owner?.close(force: true);
    await dir.delete(recursive: true);
  }
}
