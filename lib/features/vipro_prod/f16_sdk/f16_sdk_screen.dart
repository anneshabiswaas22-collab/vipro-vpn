import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

void registerF16SdkFeature(ViproProdClient client) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: F16SdkScreen.featureId,
      slug: F16SdkScreen.slug,
      title: 'Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs',
      endpoint: F16SdkScreen.endpoint,
      builder: (_) => F16SdkScreen(client: client),
    ),
  );
}

class SdkApiKeyGrant {
  const SdkApiKeyGrant({
    required this.grantId,
    required this.label,
    required this.keyPrefix,
    required this.sdkVersion,
    required this.contractSha256,
    required this.scopes,
    required this.version,
  });

  final String grantId;
  final String label;
  final String keyPrefix;
  final String sdkVersion;
  final String contractSha256;
  final List<String> scopes;
  final int version;

  factory SdkApiKeyGrant.fromJson(Map<String, dynamic> json) {
    return SdkApiKeyGrant(
      grantId: (json['grant_id'] ?? '').toString(),
      label: (json['label'] ?? '').toString(),
      keyPrefix: (json['key_prefix'] ?? '').toString(),
      sdkVersion: (json['sdk_version'] ?? '1.0.0').toString(),
      contractSha256: (json['contract_sha256'] ?? '').toString(),
      scopes: (json['scopes'] as List<dynamic>? ?? const <dynamic>[]).map((e) => e.toString()).toList(),
      version: (json['version'] is int) ? json['version'] as int : 1,
    );
  }
}

class F16SdkScreen extends StatefulWidget {
  const F16SdkScreen({super.key, required this.client});

  static const String featureId = 'R28-F16';
  static const String slug = 'frozen-v1-0-openapi-grpc-typed-client-sdks';
  static const String endpoint = '/api/v2/vipro_vpn/frozen-v1-0-openapi-grpc-typed-client-sdks';

  final ViproProdClient client;

  @override
  State<F16SdkScreen> createState() => _F16SdkScreenState();
}

class _F16SdkScreenState extends State<F16SdkScreen> {
  final TextEditingController _labelController = TextEditingController();
  ViproScreenPhase _phase = ViproScreenPhase.loading;
  List<SdkApiKeyGrant> _grants = const <SdkApiKeyGrant>[];
  String _contractSha = '';
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _labelController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _phase = ViproScreenPhase.loading;
      _errorMessage = null;
    });
    try {
      final res = await widget.client.getJson(F16SdkScreen.endpoint);
      final items = (res['items'] as List<dynamic>? ?? const <dynamic>[])
          .whereType<Map<String, dynamic>>()
          .map(SdkApiKeyGrant.fromJson)
          .toList();
      if (!mounted) return;
      setState(() {
        _contractSha = (res['contract_sha256'] ?? '').toString();
        _grants = items;
        _phase = items.isEmpty ? ViproScreenPhase.empty : ViproScreenPhase.success;
      });
    } on ViproProdApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _phase = e.isDegraded ? ViproScreenPhase.degraded : ViproScreenPhase.error;
      });
    }
  }

  Future<void> _createGrant() async {
    await widget.client.postJson(F16SdkScreen.endpoint, <String, dynamic>{
      'label': _labelController.text.trim().isEmpty ? 'default-sdk' : _labelController.text.trim(),
      'scopes': <String>['vpn:read', 'sdk:download'],
    }, idempotencyKey: 'ui-f16-${DateTime.now().millisecondsSinceEpoch}');
    _labelController.clear();
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F16: Frozen v1.0 SDK & Grants')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (_contractSha.isNotEmpty) Text('Frozen v1.0 Contract SHA-256: $_contractSha'),
            TextField(
              controller: _labelController,
              decoration: const InputDecoration(labelText: 'Grant Label'),
            ),
            const SizedBox(height: 8),
            ElevatedButton(onPressed: _createGrant, child: const Text('Mint Scoped SDK Key')),
            const SizedBox(height: 16),
            Expanded(child: _buildBody()),
          ],
        ),
      ),
    );
  }

  Widget _buildBody() {
    switch (_phase) {
      case ViproScreenPhase.loading:
        return const Center(child: CircularProgressIndicator());
      case ViproScreenPhase.error:
        return Center(child: Text('Error: ${_errorMessage ?? "Unable to load SDK grants"}'));
      case ViproScreenPhase.degraded:
        return const Center(child: Text('Degraded mode: SDK registry temporarily unreachable.'));
      case ViproScreenPhase.empty:
        return const Center(child: Text('No API key grants provisioned.'));
      case ViproScreenPhase.success:
        return ListView.builder(
          itemCount: _grants.length,
          itemBuilder: (_, idx) {
            final g = _grants[idx];
            return ListTile(
              title: Text('${g.label} (${g.keyPrefix}...)'),
              subtitle: Text('SDK v${g.sdkVersion} • Scopes: ${g.scopes.join(", ")} • Ed25519 Signed'),
            );
          },
        );
    }
  }
}
