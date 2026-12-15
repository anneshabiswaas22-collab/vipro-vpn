import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:hiddify/core/ai/import_tip.dart';

/// The desktop launcher supplies the enrollment. A partial enrollment must
/// never silently turn into an unmanaged session.
final tenantAccess = TenantAccess(
  const bool.fromEnvironment('dart.library.js_interop') ? const {} : Platform.environment,
);

class TenantAccess {
  TenantAccess(Map<String, String> environment)
    : _tenant = environment['VIPRO_REBAC_TENANT'],
      _port = environment['VIPRO_REBAC_PORT'],
      _certificate = environment['VIPRO_REBAC_CERT_FILE'],
      _tokenFile = environment['VIPRO_REBAC_TOKEN_FILE'],
      _tips = environment['VIPRO_AI_TIPS'] == '1';

  final bool _tips;
  final String? _tenant;
  final String? _port;
  final String? _certificate;
  final String? _tokenFile;

  bool get enabled => _tenant != null || _port != null || _certificate != null || _tokenFile != null;

  bool get tipsEnabled => enabled && _tips && (Platform.isLinux || Platform.isMacOS);

  Future<ImportAdvice?> importTip(ImportSignals signals) async {
    if (!tipsEnabled) return null;
    final result = await _request('/api/v2/vipro_vpn/r38-unified-ai-router-dlp-guardrails', {
      'version': 'contracts.ai.router.openai.v1',
      ...signals.toJson(),
    });
    if (result == null) return null;
    final route = result['route'];
    if (route != 'local' && route != 'r38' && route != 'byok') return null;
    for (final tip in ImportTip.values) {
      if (tip.id == result['tip']) return (tip: tip, local: route == 'local');
    }
    return null;
  }

  Future<bool> mayViewHealth() async => !enabled || await _authorize() != null;

  Future<String?> serviceTicket(String tag) async {
    final decision = await _authorize(tag: tag);
    final ticket = decision?['ticket'];
    return ticket is String && ticket.isNotEmpty && decision?['degraded_fallback_used'] == false ? ticket : null;
  }

  Future<Map<String, dynamic>?> _authorize({String? tag}) async {
    final result = await _request('/api/v2/vipro_vpn/r22-authzed-rebac-tenant-isolation', {
      'version': 'contracts.auth.rebac.grpc.v1',
      'action': tag == null ? 'view_health' : 'run_checks',
      if (tag != null) 'tag_sha256': sha256.convert(utf8.encode(tag)).toString(),
    });
    if (result?['allowed'] != true || result?['code'] != 'OK') return null;
    return result;
  }

  Future<Map<String, dynamic>?> _request(String path, Map<String, String> fields) async {
    final port = int.tryParse(_port ?? '', radix: 10);
    if ((_tenant ?? '').isEmpty ||
        port == null ||
        port < 1 ||
        port > 65535 ||
        !(_certificate ?? '').startsWith('/') ||
        !(_tokenFile ?? '').startsWith('/')) {
      return null;
    }
    if (!Platform.isLinux && !Platform.isMacOS) return null;
    HttpClient? client;
    try {
      final security = SecurityContext();
      security.setTrustedCertificatesBytes(await File(_certificate!).readAsBytes());
      client = HttpClient(context: security);
      client.findProxy = (_) => 'DIRECT';
      client.connectionTimeout = const Duration(milliseconds: 1500);
      return await _post(client, port, path, fields).timeout(const Duration(seconds: 5));
    } on Exception {
      // Never log tokens, proxy names, server responses or local paths.
      return null;
    } finally {
      client?.close(force: true);
    }
  }

  Future<Map<String, dynamic>?> _post(HttpClient client, int port, String path, Map<String, String> fields) async {
    final file = File(_tokenFile!);
    final stat = await file.stat();
    if (stat.type != FileSystemEntityType.file || stat.mode & 0x3f != 0 || stat.size > 8193) return null;
    final token = (await file.readAsString()).trim();
    if (token.isEmpty) return null;
    final request = await client.postUrl(Uri.https('127.0.0.1:$port', path));
    request.followRedirects = false;
    request.headers.contentType = ContentType.json;
    request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
    request.write(jsonEncode({...fields, 'tenant_id': _tenant}));
    final response = await request.close();
    if (response.statusCode != HttpStatus.ok || response.headers.contentType?.mimeType != 'application/json') {
      return null;
    }
    final result = jsonDecode(await utf8.decoder.bind(response).join());
    return result is Map<String, dynamic> ? result : null;
  }
}
