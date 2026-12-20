import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F23: R37 Embedded Analytics & Executive Dashboards.
/// Part of #2 (R28-F23), Refs #18.
void registerF23BiAnalyticsFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F23',
      slug: 'r37-embedded-analytics-executive-dashboards',
      title: 'Embedded Analytics & BI',
      endpoint: '/api/v2/vipro_vpn/r37-embedded-analytics-executive-dashboards',
      builder: (_) => const F23BiAnalyticsScreen(),
    ),
  );
}

class F23BiAnalyticsScreen extends StatefulWidget {
  const F23BiAnalyticsScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F23BiAnalyticsScreen> createState() => _F23BiAnalyticsScreenState();
}

class _F23BiAnalyticsScreenState extends State<F23BiAnalyticsScreen> {
  final TextEditingController _dashboardController = TextEditingController(text: 'exec-fleet-latency');

  bool _loading = false;
  bool _degraded = false;
  String? _error;
  String? _embedTokenPreview;

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _dashboardController.dispose();
    super.dispose();
  }

  Future<void> _mintEmbedToken() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final resp = await _client.postJson(
        '/api/v2/vipro_vpn/r37-embedded-analytics-executive-dashboards/embed-token',
        <String, dynamic>{'dashboard_id': _dashboardController.text.trim(), 'ttl_seconds': 300},
      );
      final jwt = (resp['embed_jwt'] ?? '') as String;
      setState(() {
        _degraded = (resp['degraded'] ?? false) as bool;
        _embedTokenPreview = jwt.length > 24 ? '${jwt.substring(0, 24)}...' : jwt;
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Embed JWT minting failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F23 Embedded Analytics & BI')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_degraded)
              const Card(
                color: Colors.amberAccent,
                child: Padding(
                  padding: EdgeInsets.all(12),
                  child: Text('Degraded mode: OWN15_PROVIDER_UNAVAILABLE (local RS256 token minted).'),
                ),
              ),
            if (_error != null) Text(_error!, style: const TextStyle(color: Colors.red)),
            TextField(
              key: const Key('f23_dashboard_input'),
              controller: _dashboardController,
              decoration: const InputDecoration(labelText: 'Executive Dashboard ID'),
            ),
            const SizedBox(height: 12),
            ElevatedButton(
              key: const Key('f23_mint_button'),
              onPressed: _loading ? null : _mintEmbedToken,
              child: const Text('Mint Short-Lived RS256 Embed JWT'),
            ),
            const SizedBox(height: 16),
            if (_loading) const Center(child: CircularProgressIndicator()),
            if (!_loading && _embedTokenPreview != null) Text('RS256 Embed Token Ready: $_embedTokenPreview'),
          ],
        ),
      ),
    );
  }
}
