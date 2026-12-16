// Desktop integration smoke test. Supply a locally built tenant-access binary.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:hiddify/core/auth/tenant_access.dart';

void check(bool condition, String failure) {
  if (!condition) throw StateError(failure);
}

Future<void> main(List<String> args) async {
  if (args.length != 1) throw ArgumentError('Supply the tenant-access binary path');
  final dir = await Directory.systemTemp.createTemp('vipro-rebac-');
  Process? server;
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
    await File('${dir.path}/config.json').writeAsString(
      jsonEncode({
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
    final access = TenantAccess(env);
    check(!TenantAccess({}).enabled, 'Default enrollment changed');
    check(!await TenantAccess({'VIPRO_REBAC_PORT': ''}).mayViewHealth(), 'Partial enrollment accepted');
    check(await access.serviceTicket('proxy') == null, 'Granted while offline');
    server = await Process.start(args.single, [dir.path]);
    var ready = false;
    for (var i = 0; i < 30 && !ready; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
      ready = await access.mayViewHealth();
    }
    check(ready, 'Health read failed');
    final other = TenantAccess({...env, 'VIPRO_REBAC_TENANT': 'other'});
    check(!await other.mayViewHealth(), 'Cross-tenant read');
    check(await other.serviceTicket('proxy') == null, 'Cross-tenant ticket');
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
    stdout.writeln('Desktop tenant access smoke test passed');
  } finally {
    server?.kill();
    await server?.exitCode;
    await dir.delete(recursive: true);
  }
}
