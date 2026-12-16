// Desktop integration smoke test. Supply a locally built tenant-access binary.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:hiddify/core/ai/import_tip.dart';
import 'package:hiddify/core/auth/tenant_access.dart';
import 'package:hiddify/utils/link_parsers.dart';

void check(bool condition, String failure) {
  if (!condition) throw StateError(failure);
}

Future<void> main(List<String> args) async {
  if (args.length != 1) throw ArgumentError('Supply the tenant-access binary path');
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
    var unavailable = false;
    owner.listen((request) async {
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
    final access = TenantAccess({...env, 'VIPRO_AI_TIPS': '1'});
    check(!TenantAccess({}).enabled, 'Default enrollment changed');
    check(!await TenantAccess({'VIPRO_REBAC_PORT': ''}).mayViewHealth(), 'Partial enrollment accepted');
    check(await access.serviceTicket('proxy') == null, 'Granted while offline');
    server = await Process.start(args.single, [dir.path], environment: {'SSL_CERT_FILE': '${dir.path}/access.crt'});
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
    final advice = await access.importTip(signals);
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
    await file.writeAsString('rotated');
    check(!await access.mayViewHealth(), 'Stale token accepted');
    check(await access.importTip(signals) == null && calls == 5, 'Stale token reached R38');
    stdout.writeln('Desktop tenant access and private import tip smoke test passed');
  } finally {
    server?.kill();
    await server?.exitCode;
    await owner?.close(force: true);
    await dir.delete(recursive: true);
  }
}
