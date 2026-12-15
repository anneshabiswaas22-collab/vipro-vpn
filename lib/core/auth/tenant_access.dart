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
      _telemetry = environment['VIPRO_TELEMETRY'] == '1',
      _tips = environment['VIPRO_AI_TIPS'] == '1';

  final bool _tips;
  final bool _telemetry;
  final String? _tenant;
  final String? _port;
  final String? _certificate;
  final String? _tokenFile;
  HttpClient? _telemetryClient;
  String? _telemetryPin;

  bool get enabled => _tenant != null || _port != null || _certificate != null || _tokenFile != null;

  bool get tipsEnabled => enabled && _tips && (Platform.isLinux || Platform.isMacOS);

  bool get telemetryAvailable =>
      _telemetry &&
      (_tenant ?? '').isNotEmpty &&
      _port != null &&
      _certificate != null &&
      _tokenFile != null &&
      (Platform.isLinux || Platform.isMacOS);
  String get telemetryScope => sha256.convert(utf8.encode(_tenant ?? '')).toString();

  static const _telemetryPath = '/api/v2/vipro_vpn/r07-telemetry-error-usage-metering-hook';

  void closeTelemetry() {
    _telemetryClient?.close(force: true);
    _telemetryClient = null;
    _telemetryPin = null;
  }

  // Each measurement still reads the token and pinned certificate. Reuse
  // the loopback TLS session only within a burst for the same enrollment.
  HttpClient _client(String path, List<int> certificate) {
    final telemetry = path == _telemetryPath;
    if (telemetry) {
      final pin = sha256.convert(certificate).toString();
      if (_telemetryPin != pin) closeTelemetry();
      if (_telemetryClient case final existing?) return existing;
      _telemetryPin = pin;
    }
    final security = SecurityContext()..setTrustedCertificatesBytes(certificate);
    final client = HttpClient(context: security);
    client.findProxy = (_) => 'DIRECT';
    client.connectionTimeout = const Duration(milliseconds: 1500);
    if (telemetry) {
      client.idleTimeout = const Duration(seconds: 10);
      _telemetryClient = client;
    }
    return client;
  }

  Future<void> reportUsage(List<Map<String, String>> events) async {
    if (!telemetryAvailable) return;
    await _request(_telemetryPath, [
      for (final fields in events) {...fields, 'version': 'contracts.telemetry.otel.v1'},
    ]);
  }

  Future<ImportAdvice?> importTip(ImportSignals signals, {bool meter = false}) async {
    if (!tipsEnabled) return null;
    final result = await _request('/api/v2/vipro_vpn/r38-unified-ai-router-dlp-guardrails', [
      {'version': 'contracts.ai.router.openai.v1', ...signals.toJson()},
    ], meter: meter && telemetryAvailable);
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
    final result = await _request('/api/v2/vipro_vpn/r22-authzed-rebac-tenant-isolation', [
      {
        'version': 'contracts.auth.rebac.grpc.v1',
        'action': tag == null ? 'view_health' : 'run_checks',
        if (tag != null) 'tag_sha256': sha256.convert(utf8.encode(tag)).toString(),
      },
    ]);
    if (result?['allowed'] != true || result?['code'] != 'OK') return null;
    return result;
  }

  Future<Map<String, dynamic>?> _request(String path, List<Map<String, String>> records, {bool meter = false}) async {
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
    var keep = false;
    try {
      client = _client(path, await File(_certificate!).readAsBytes());
      final result = await _post(client, port, path, records, meter: meter).timeout(const Duration(seconds: 5));
      keep = result != null && identical(client, _telemetryClient);
      return result;
    } on Exception {
      // Never log tokens, proxy names, server responses or local paths.
      return null;
    } finally {
      if (!keep && client != null) {
        if (identical(client, _telemetryClient)) {
          closeTelemetry();
        } else {
          client.close(force: true);
        }
      }
    }
  }

  Future<Map<String, dynamic>?> _post(
    HttpClient client,
    int port,
    String path,
    List<Map<String, String>> records, {
    bool meter = false,
  }) async {
    final file = File(_tokenFile!);
    final stat = await file.stat();
    if (stat.type != FileSystemEntityType.file || stat.mode & 0x3f != 0 || stat.size > 8193) return null;
    final token = (await file.readAsString()).trim();
    if (token.isEmpty) return null;
    final request = await client.postUrl(Uri.https('127.0.0.1:$port', path));
    request.followRedirects = false;
    request.headers.contentType = ContentType.json;
    request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
    if (meter) request.headers.set('X-Vipro-Telemetry', '1');
    final items = [
      for (final fields in records) {...fields, 'tenant_id': _tenant},
    ];
    request.write(jsonEncode(items.length == 1 ? items.single : items));
    final response = await request.close();
    final expected = path == _telemetryPath ? HttpStatus.accepted : HttpStatus.ok;
    if (response.statusCode != expected || response.headers.contentType?.mimeType != 'application/json') {
      return null;
    }
    final result = jsonDecode(await utf8.decoder.bind(response).join());
    return result is Map<String, dynamic> ? result : null;
  }
}
